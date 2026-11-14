/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "download.h"
#include "sz_node/http.h"
#include "sz_node/fs.h"
#include "sz_node/utils/shutdown.h"
#include "sz_common/buffers.h"
#include "sz_common/requests/requests.h"
#include <llhttp.h>
#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstdio>
#include <cstring>
#include <memory>
#include <netinet/in.h>
#include <new>
#include <string_view>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <unistd.h>
#include <unordered_map>

using Clock = std::chrono::steady_clock;
static constexpr size_t MAX_REQUEST_BYTES = 16 * 1024;
static_assert(PERMISSION_BATCH_MAX_SIZE <= BUFF_SU);
static_assert(VOUCHER_BATCH_MAX_SIZE <= BUFF_SU);
static_assert(HASH_BATCH_HEADER_SIZE == VOUCHER_BATCH_HEADER_SIZE);
static constexpr uint16_t READ_SIZE = 4096;
static constexpr uint32_t READ_EVENTS = EPOLLIN | EPOLLRDHUP;
static constexpr auto CONNECTION_TIMEOUT = std::chrono::seconds(10);
static constexpr std::string_view OK =
    "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 3\r\n\r\nok\n";
static constexpr std::string_view NO_CONTENT =
    "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n";
static constexpr std::string_view NOT_FOUND =
    "HTTP/1.1 404 Not Found\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";
static constexpr std::string_view BAD_REQUEST =
    "HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";
static constexpr std::string_view FORBIDDEN =
    "HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";
static constexpr std::string_view TOO_LARGE =
    "HTTP/1.1 413 Content Too Large\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";
static constexpr std::string_view FAILED =
    "HTTP/1.1 500 Internal Server Error\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";

struct BlobRequestState {
    std::array<uint8_t, BLOB_PUT_REQUEST_SIZE> header;
    size_t header_size = 0;
    size_t header_limit = REQUEST_HEADER_SIZE;
    RequestKind kind{};
    uint64_t remaining = 0;
    Vec* upload_buffer = nullptr;
    bool started = false;
    bool ended = false; // FS rejected the request or the final operation has been sent.
    bool in_flight = false;
    bool waiting_reply = false;
    bool got_reply = false;
};

struct HttpConnection {
    int fd = -1;
    uint32_t events = READ_EVENTS;
    llhttp_t parser{};
    std::array<char, 7> target;
    size_t target_size = 0;
    size_t received = 0;
    bool headers_done = false;
    bool request_done = false;
    bool is_blob = false;
    BufferStore* buffers = nullptr;
    BlobRequestState blob;
    BlobDownload download;
    std::array<char, 128 + ACCOUNT_RESPONSE_SIZE> response_bytes;
    std::string_view response;
    Clock::time_point deadline = Clock::now() + CONNECTION_TIMEOUT;
};

struct HttpServer {
    Actor* actor;
    size_t max_connections;
    int listener = -1;
    ConnID next_id = 0;
    llhttp_settings_t settings{};
    std::unordered_map<ConnID, HttpConnection> connections;
    BufferStore* buffers = nullptr;
    EventBuffer* events = nullptr;
    MsgBuffer* incoming = nullptr;
    MsgBuffer* outgoing = nullptr;

    ~HttpServer() {
        for (const auto& [id, connection] : connections) {
            if (connection.fd >= 0) {
                close(connection.fd);
            }
            put_buff(buffers, connection.blob.upload_buffer);
        }
        if (listener >= 0) {
            close(listener);
        }
        delete_event_buffer(events);
        delete_msg_buffer(incoming);
        delete_msg_buffer(outgoing);
        delete_buffer_store(buffers);
    }
};

static bool is_batch_request(RequestKind kind) {
    return kind == REQUEST_NEW_PERMISSIONS || kind == REQUEST_REVOKE_PERMISSIONS ||
        kind == REQUEST_QUEUE_VOUCHERS;
}

static bool read_http_request(HttpConnection& connection) {
    char bytes[READ_SIZE];
    RequestKind kind = connection.blob.kind;
    bool capped = !connection.headers_done ||
        (kind != REQUEST_BLOB_PUT && !is_batch_request(kind));
    size_t available = capped ? MAX_REQUEST_BYTES - connection.received : sizeof(bytes);
    if (const Vec* upload = connection.blob.upload_buffer; upload && kind == REQUEST_BLOB_PUT) {
        // Decoded body bytes cannot exceed the number of socket bytes read here.
        available = std::min(available, upload->cap - upload->len);
    }
    if (!available) {
        return true;
    }

    ssize_t n = recv(connection.fd, bytes, std::min(available, sizeof(bytes)), 0);
    if (n <= 0) {
        return n < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK);
    }

    connection.received += n;
    connection.deadline = Clock::now() + CONNECTION_TIMEOUT;
    llhttp_errno_t result = llhttp_execute(&connection.parser, bytes, n);
    kind = connection.blob.kind;
    if (result == HPE_OK && kind != REQUEST_BLOB_PUT && !is_batch_request(kind) &&
        connection.received == MAX_REQUEST_BYTES) {
        connection.response = TOO_LARGE;
    } else if (result != HPE_OK && !connection.request_done && connection.response.empty()) {
        connection.response = BAD_REQUEST;
    }
    return true;
}

static bool write_http_response(HttpConnection& connection) {
    auto& response = connection.response;
    if (response.empty()) {
        uint64_t before = connection.download.sent;
        bool keep = write_blob_download(connection.fd, connection.download);
        if (connection.download.sent != before) {
            connection.deadline = Clock::now() + CONNECTION_TIMEOUT;
        }
        return keep;
    }

    ssize_t n = send(connection.fd, response.data(), response.size(), MSG_NOSIGNAL);
    if (n <= 0) {
        return n < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK);
    }
    response.remove_prefix(n);
    connection.deadline = Clock::now() + CONNECTION_TIMEOUT;
    return !response.empty() || connection.download.fd >= 0;
}

static void submit_blob_step(HttpServer& server, ConnID id, HttpConnection& connection) {
    BlobRequestState& blob = connection.blob;
    if (blob.in_flight || blob.waiting_reply || blob.ended ||
        !msg_has_room(server.outgoing, PRIORITY_WORK)) {
        return;
    }

    int code;
    Vec* data = nullptr;
    bool get = blob.kind == REQUEST_BLOB_GET;
    if (get && blob.started) {
        if (connection.fd >= 0) {
            return;
        }
        code = FS_BLOB_RELEASE;
        blob.ended = true;
    } else if (connection.fd < 0 || !connection.response.empty()) {
        if (!blob.started) {
            return;
        }
        code = FS_BLOB_ABORT;
        blob.ended = true;
    } else if (!blob.started) {
        if (blob.header_size != blob.header_limit ||
            (blob.kind != REQUEST_BLOB_PUT && !connection.request_done)) {
            return;
        }
        if (is_batch_request(blob.kind)) {
            data = blob.upload_buffer;
            blob.upload_buffer = nullptr;
            code = blob.kind == REQUEST_QUEUE_VOUCHERS ? FS_VOUCHER_BATCH : FS_PERMISSION_BATCH;
        } else {
            data = grab_buff(server.buffers, BUFF_XXS);
            if (!data) {
                connection.response = FAILED;
                return;
            }
            vec_write(data, blob.header.data(), blob.header_size);
            code = get ? FS_BLOB_OPEN : FS_BLOB_REQUEST;
        }
        blob.started = true;
        blob.ended = blob.kind != REQUEST_BLOB_PUT && !get;
    } else if (blob.upload_buffer && blob.upload_buffer->len &&
               (connection.request_done || blob.upload_buffer->len == blob.upload_buffer->cap)) {
        code = FS_BLOB_DATA;
        data = blob.upload_buffer;
        blob.upload_buffer = nullptr;
    } else if (connection.request_done) {
        code = FS_BLOB_END;
        blob.ended = true;
    } else {
        return;
    }

    *consume_msg(server.outgoing) = Msg{
        .too = ACTOR_FS, .from = ACTOR_RPC, .reliable = true, .id = id,
        .code = code, .priority = PRIORITY_WORK, .data = data,
    };
    blob.in_flight = true;
}

static void prepare_blob_response(HttpConnection& connection, Msg& msg) {
    if (msg.code == FS_ACCOUNT_MISSING) {
        connection.response = NOT_FOUND;
        return;
    }
    if (connection.blob.kind == REQUEST_BLOB_DELETE) {
        if (msg.code == FS_BLOB_REPLY && !msg.data) {
            connection.response = NO_CONTENT;
        } else {
            connection.response = msg.code == FS_BLOB_DENIED ? FORBIDDEN : FAILED;
        }
        return;
    }

    bool get = connection.blob.kind == REQUEST_BLOB_GET;
    bool opened = get && msg.code == FS_BLOB_OPENED;
    size_t metadata_size = get ? BLOB_GET_RESPONSE_SIZE : BLOB_PUT_RESPONSE_SIZE;
    if (connection.blob.kind == REQUEST_ACCOUNT) {
        metadata_size = ACCOUNT_RESPONSE_SIZE;
    } else if (connection.blob.kind == REQUEST_QUEUE_VOUCHERS) {
        metadata_size = VOUCHER_BATCH_RESPONSE_SIZE;
    } else if (is_batch_request(connection.blob.kind)) {
        metadata_size = HASH_BATCH_RESPONSE_SIZE;
    }
    uint64_t length = metadata_size;
    if (opened && msg.data && msg.data->len == sizeof(FSBlobRead) && msg.owned_fd) {
        auto& download = connection.download;
        memcpy(&download.file, msg.data->b, sizeof(download.file));
        download.fd = msg_take_fd(&msg);
        metadata_size = BLOB_GET_HEADER_SIZE;
        length = metadata_size + download.file.size;
    } else if (msg.code != FS_BLOB_REPLY || !msg.data || msg.data->len != metadata_size) {
        connection.response = FAILED;
        return;
    }

    auto& bytes = connection.response_bytes;
    int header = std::snprintf(bytes.data(), bytes.size(),
        "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: application/octet-stream\r\n"
        "Content-Length: %llu\r\n\r\n", static_cast<unsigned long long>(length));
    if (header < 0 || static_cast<size_t>(header) + metadata_size > bytes.size()) {
        connection.download.close_file();
        connection.response = FAILED;
        return;
    }

    char* body = bytes.data() + header;
    if (opened) {
        const FSBlobRead& file = connection.download.file;
        marshal_blob_get_header(reinterpret_cast<uint8_t*>(body), &file.hash, file.size);
    } else {
        memcpy(body, msg.data->b, metadata_size);
    }
    connection.response = {bytes.data(), static_cast<size_t>(header) + metadata_size};
}

static void handle_blob_reply(HttpServer& server, Msg& msg) {
    auto it = server.connections.find(msg.id);
    if (it == server.connections.end()) {
        return;
    }
    HttpConnection& connection = it->second;
    BlobRequestState& blob = connection.blob;
    if (msg.is_wiped && msg.from == ACTOR_RPC) {
        blob.in_flight = false;
        // The buffer return and reply use separate queues and can arrive in either order.
        blob.waiting_reply = !blob.got_reply &&
            (msg.code == FS_BLOB_REPLY || msg.code == FS_BLOB_FAILED ||
             msg.code == FS_BLOB_OPENED || msg.code == FS_BLOB_DENIED ||
             msg.code == FS_ACCOUNT_MISSING);
        if (msg.code == FS_BLOB_DATA && connection.fd >= 0 &&
            !connection.request_done && connection.response.empty()) {
            // FS already reset the buffer cursor. Refill it on the next socket read.
            blob.upload_buffer = msg.data;
        } else {
            put_buff(server.buffers, msg.data);
        }
        msg.data = nullptr;
    } else if (msg.from == ACTOR_FS) {
        blob.got_reply = true;
        blob.ended = msg.code != FS_BLOB_OPENED;
        blob.waiting_reply = false;
        if (connection.fd >= 0 && connection.response.empty()) {
            prepare_blob_response(connection, msg);
        }
    }
}

static bool update_socket_interest(HttpServer& server, ConnID id, HttpConnection& connection) {
    const BlobRequestState& blob = connection.blob;
    bool put_ready = blob.kind == REQUEST_BLOB_PUT && blob.header_size == blob.header_limit;
    bool buffer_full = blob.kind == REQUEST_BLOB_PUT && blob.upload_buffer &&
        blob.upload_buffer->len == blob.upload_buffer->cap;
    uint32_t events = 0;
    if (!connection.response.empty() || connection.download.fd >= 0) {
        events = EPOLLOUT;
    } else if (!connection.request_done && !blob.in_flight && !blob.waiting_reply &&
               !buffer_full && (blob.started || !put_ready)) {
        events = READ_EVENTS;
    }
    if (events == connection.events) {
        return true;
    }
    connection.events = events;
    EpollEvent event{.events = events, .fd = connection.fd, .tag = id};
    return ctl_epoll(server.actor, &event, EPOLL_CTL_MOD) == 0;
}

static void* poll_http(void* context) {
    std::unique_ptr<HttpServer> server(static_cast<HttpServer*>(context));
    Actor* actor = server->actor;

    // sendfile has no MSG_NOSIGNAL flag. Socket errors still reach the loop as errno.
    sigset_t signals;
    sigemptyset(&signals);
    sigaddset(&signals, SIGPIPE);
    if (pthread_sigmask(SIG_BLOCK, &signals, nullptr) != 0) {
        sz_shutdown();
        return nullptr;
    }

    while (!should_shutdown()) {
        poll_actor(actor, server->events, server->incoming, server->outgoing, 100);
        if (server->events->size < 0) {
            sz_shutdown();
            break;
        }
        if (should_shutdown()) {
            break;
        }

        while (Msg* msg = consume_msg(server->incoming)) {
            handle_blob_reply(*server, *msg);
            msg_discard(msg);
        }

        for (int i = 0; i < server->events->size; i++) {
            const EpollEvent& event = server->events->events[i];
            int fd = event.fd;
            if (fd == server->listener) {
                int client = accept4(fd, nullptr, nullptr, SOCK_NONBLOCK | SOCK_CLOEXEC);
                if (client < 0) {
                    continue;
                }
                if (server->connections.size() == server->max_connections) {
                    close(client);
                    continue;
                }
                do {
                    ++server->next_id;
                } while (!server->next_id || server->connections.contains(server->next_id));
                ConnID id = server->next_id;
                EpollEvent read{.events = READ_EVENTS, .fd = client, .tag = id};
                if (ctl_epoll(actor, &read, EPOLL_CTL_ADD) != 0) {
                    close(client);
                    continue;
                }
                auto& connection = server->connections.try_emplace(id).first->second;
                connection.fd = client;
                connection.buffers = server->buffers;
                llhttp_init(&connection.parser, HTTP_REQUEST, &server->settings);
                connection.parser.data = &connection;
                continue;
            }

            auto it = server->connections.find(event.tag);
            if (it == server->connections.end() || it->second.fd != fd) {
                continue;
            }
            auto& connection = it->second;
            bool keep = !(event.events & (EPOLLERR | EPOLLHUP));
            if (keep && !connection.request_done && connection.response.empty() &&
                (event.events & READ_EVENTS)) {
                keep = read_http_request(connection);
            } else if (keep && (event.events & EPOLLOUT) &&
                       (!connection.response.empty() || connection.download.fd >= 0)) {
                keep = write_http_response(connection);
            }
            if (!keep) {
                close(fd);
                connection.fd = -1;
            }
        }

        auto now = Clock::now();
        for (auto it = server->connections.begin(); it != server->connections.end();) {
            auto& [id, connection] = *it;
            if (connection.fd >= 0 && connection.deadline <= now) {
                close(connection.fd);
                connection.fd = -1;
            }
            if (connection.fd < 0) {
                connection.download.close_file();
            }
            if (connection.is_blob) {
                submit_blob_step(*server, id, connection);
            }
            if (connection.fd >= 0 && !update_socket_interest(*server, id, connection)) {
                close(connection.fd);
                connection.fd = -1;
            }

            // Keep the request ID until FS has returned its buffer and settled the blob.
            const BlobRequestState& blob = connection.blob;
            if (connection.fd < 0 && !blob.in_flight && !blob.waiting_reply &&
                (!blob.started || blob.ended)) {
                put_buff(server->buffers, blob.upload_buffer);
                it = server->connections.erase(it);
            } else {
                ++it;
            }
        }
        if (server->incoming->cursor_ || server->outgoing->cursor_) {
            update_actor(actor, &server->incoming->cursor_, &server->outgoing->cursor_);
        }
    }
    return nullptr;
}

ActorThread* start_http(Actor* actor, const HttpConfig* config, uint16_t* bound_port) {
    if (!actor || actor->id_ != ACTOR_RPC || !config || !config->max_connections ||
        config->max_connections > UINT16_MAX) {
        return nullptr;
    }
    auto server = std::unique_ptr<HttpServer>(
        new (std::nothrow) HttpServer{.actor = actor, .max_connections = config->max_connections});
    auto thread = std::unique_ptr<ActorThread>(new (std::nothrow) ActorThread{});
    if (!server || !thread) {
        return nullptr;
    }
    server->events = new_event_buffer(actor->events_size);
    server->incoming = new_msg_buffer(actor->events_size);
    server->outgoing = new_msg_buffer(actor->events_size);
    server->buffers = new_buffer_store(nullptr);
    server->listener = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (!server->events || !server->incoming || !server->outgoing ||
        !server->buffers || server->listener < 0) {
        return nullptr;
    }

    sockaddr_in addr{.sin_family = AF_INET, .sin_port = htons(config->port),
                     .sin_addr = {htonl(INADDR_LOOPBACK)}};
    socklen_t addr_size = sizeof(addr);
    int fd = server->listener;
    if (bind(fd, reinterpret_cast<sockaddr*>(&addr), addr_size) != 0 ||
        listen(fd, SOMAXCONN) != 0 ||
        getsockname(fd, reinterpret_cast<sockaddr*>(&addr), &addr_size) != 0) {
        return nullptr;
    }
    EpollEvent listener{.events = EPOLLIN, .fd = fd};
    if (ctl_epoll(actor, &listener, EPOLL_CTL_ADD) != 0) {
        return nullptr;
    }

    llhttp_settings_init(&server->settings);
    server->settings.on_url = [](llhttp_t* parser, const char* bytes, size_t size) {
        auto& connection = *static_cast<HttpConnection*>(parser->data);
        if (connection.target_size <= connection.target.size() &&
            size <= connection.target.size() - connection.target_size) {
            memcpy(connection.target.data() + connection.target_size, bytes, size);
            connection.target_size += size;
        } else {
            connection.target_size = connection.target.size() + 1;
        }
        return 0;
    };
    server->settings.on_headers_complete = [](llhttp_t* parser) {
        auto& connection = *static_cast<HttpConnection*>(parser->data);
        std::string_view target(connection.target.data(),
                                std::min(connection.target_size, connection.target.size()));
        bool post = llhttp_get_method(parser) == HTTP_POST;
        bool exact = connection.target_size == target.size();
        connection.is_blob = post && exact && target == "/social";
        if (parser->upgrade) {
            connection.response = BAD_REQUEST;
        } else if (!connection.is_blob && !(post && exact && target == "/health")) {
            connection.response = NOT_FOUND;
        } else if (!connection.is_blob && parser->content_length >= MAX_REQUEST_BYTES) {
            connection.response = TOO_LARGE;
        } else {
            connection.headers_done = true;
            return 0;
        }
        return static_cast<int>(HPE_PAUSED);
    };
    server->settings.on_body = [](llhttp_t* parser, const char* bytes, size_t size) {
        auto& connection = *static_cast<HttpConnection*>(parser->data);
        if (!connection.is_blob) {
            return 0;
        }
        BlobRequestState& blob = connection.blob;

        // HTTP reads may split the shared header or include the first ciphertext bytes.
        while (blob.header_size < blob.header_limit) {
            size_t take = std::min(size, blob.header_limit - blob.header_size);
            memcpy(blob.header.data() + blob.header_size, bytes, take);
            blob.header_size += take;
            bytes += take;
            size -= take;
            if (blob.header_size < blob.header_limit) {
                return 0;
            }

            if (blob.header_limit == REQUEST_HEADER_SIZE) {
                // The shared header starts with version:u16 and request kind:u16.
                uint16_t kind = (static_cast<uint16_t>(blob.header[2]) << 8) | blob.header[3];
                switch (kind) {
                case REQUEST_ACCOUNT:
                    blob.header_limit = ACCOUNT_REQUEST_HEADER_SIZE;
                    break;
                case REQUEST_BLOB_GET:
                    blob.header_limit = BLOB_GET_REQUEST_SIZE;
                    break;
                case REQUEST_BLOB_PUT:
                    blob.header_limit = BLOB_PUT_REQUEST_SIZE;
                    break;
                case REQUEST_BLOB_DELETE:
                    blob.header_limit = BLOB_DELETE_REQUEST_SIZE;
                    break;
                case REQUEST_NEW_PERMISSIONS:
                case REQUEST_REVOKE_PERMISSIONS:
                case REQUEST_QUEUE_VOUCHERS:
                    blob.header_limit = HASH_BATCH_HEADER_SIZE;
                    break;
                default:
                    connection.response = BAD_REQUEST;
                    return -1;
                }
                blob.kind = static_cast<RequestKind>(kind);
                continue;
            }

            if (blob.kind == REQUEST_ACCOUNT && blob.header_limit == ACCOUNT_REQUEST_HEADER_SIZE) {
                // The username length follows the version and kind.
                size_t length = (static_cast<size_t>(blob.header[4]) << 8) | blob.header[5];
                if (!length || length > ACCOUNT_USERNAME_MAX) {
                    connection.response = BAD_REQUEST;
                    return -1;
                }
                blob.header_limit += length;
                continue;
            }

            if (is_batch_request(blob.kind)) {
                // The count is big-endian and determines the complete signed body size.
                uint32_t count = 0;
                for (size_t i = HASH_BATCH_HEADER_SIZE - sizeof(count); i < HASH_BATCH_HEADER_SIZE; ++i) {
                    count = (count << 8) | blob.header[i];
                }
                bool vouchers = blob.kind == REQUEST_QUEUE_VOUCHERS;
                uint32_t max_count = vouchers ? VOUCHER_BATCH_MAX_COUNT : PERMISSION_BATCH_MAX_COUNT;
                if (!count || count > max_count) {
                    connection.response = BAD_REQUEST;
                    return -1;
                }
                size_t entry_size = vouchers ? VOUCHER_SUBMISSION_SIZE : HASH_SIZE;
                size_t total = blob.header_limit + count * entry_size + SIGNATURE_SIZE;
                blob.upload_buffer = grab_buff(connection.buffers, total);
                if (!blob.upload_buffer) {
                    connection.response = FAILED;
                    return -1;
                }
                vec_write(blob.upload_buffer, blob.header.data(), blob.header_size);
                blob.remaining = total - blob.header_size;
                break;
            }

            Request request{};
            if (parse_request(&request, blob.header.data(), blob.header_size) != 0) {
                connection.response = BAD_REQUEST;
                return -1;
            }
            if (blob.kind == REQUEST_BLOB_PUT) {
                blob.remaining = request.data.blob.ciphertext_size;
            }
        }

        if (size > blob.remaining) {
            connection.response = BAD_REQUEST;
            return -1;
        }
        if (size) {
            if (!blob.upload_buffer) {
                blob.upload_buffer = grab_buff(connection.buffers, BUFF_SU);
            }
            if (!blob.upload_buffer || !vec_write(blob.upload_buffer, bytes, size)) {
                connection.response = FAILED;
                return -1;
            }
            blob.remaining -= size;
        }
        return 0;
    };
    server->settings.on_message_complete = [](llhttp_t* parser) {
        auto& connection = *static_cast<HttpConnection*>(parser->data);
        connection.request_done = true;
        if (!connection.is_blob) {
            connection.response = OK;
        } else if (connection.blob.kind == RequestKind{} ||
                   connection.blob.header_size != connection.blob.header_limit ||
                   connection.blob.remaining) {
            connection.response = BAD_REQUEST;
        }
        return static_cast<int>(HPE_PAUSED);
    };

    if (pthread_create(&thread->t, nullptr, poll_http, server.get()) != 0) {
        return nullptr;
    }
    server.release();
    if (bound_port) {
        *bound_port = ntohs(addr.sin_port);
    }
    return thread.release();
}
