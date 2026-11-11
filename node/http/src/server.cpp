/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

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
static constexpr uint16_t READ_SIZE = 4096;
static constexpr uint32_t READ_EVENTS = EPOLLIN | EPOLLRDHUP;
static constexpr auto CONNECTION_TIMEOUT = std::chrono::seconds(10);
static constexpr std::string_view OK =
    "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 3\r\n\r\nok\n";
static constexpr std::string_view NOT_FOUND =
    "HTTP/1.1 404 Not Found\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";
static constexpr std::string_view BAD_REQUEST =
    "HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";
static constexpr std::string_view TOO_LARGE =
    "HTTP/1.1 413 Content Too Large\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";
static constexpr std::string_view FAILED =
    "HTTP/1.1 500 Internal Server Error\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";
static constexpr std::string_view PUT_RESPONSE =
    "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: application/octet-stream\r\n"
    "Content-Length: 6\r\n\r\n";
static_assert(BLOB_PUT_RESPONSE_SIZE == 6);

struct Upload {
    std::array<uint8_t, BLOB_PUT_REQUEST_SIZE> header;
    size_t header_size = 0;
    uint64_t remaining = 0;
    Vec* chunk = nullptr;
    bool started = false;
    bool ended = false; // END or ABORT sent, or FS already rejected the upload.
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
    bool is_upload = false;
    BufferStore* buffers = nullptr;
    Upload upload;
    std::array<char, PUT_RESPONSE.size() + BLOB_PUT_RESPONSE_SIZE> put_response;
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
            put_buff(buffers, connection.upload.chunk);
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

static bool read_http_request(HttpConnection& connection) {
    char bytes[READ_SIZE];
    bool capped = !connection.headers_done || !connection.is_upload;
    size_t available = capped ? MAX_REQUEST_BYTES - connection.received : sizeof(bytes);
    ssize_t n = recv(connection.fd, bytes, std::min(available, sizeof(bytes)), 0);
    if (n <= 0) {
        return n < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK);
    }

    connection.received += n;
    connection.deadline = Clock::now() + CONNECTION_TIMEOUT;
    llhttp_errno_t result = llhttp_execute(&connection.parser, bytes, n);
    if (result == HPE_OK && (!connection.headers_done || !connection.is_upload) &&
        connection.received == MAX_REQUEST_BYTES) {
        connection.response = TOO_LARGE;
    } else if (result != HPE_OK && !connection.request_done && connection.response.empty()) {
        connection.response = BAD_REQUEST;
    }
    return true;
}

static bool write_http_response(HttpConnection& connection) {
    auto& response = connection.response;
    ssize_t n = send(connection.fd, response.data(), response.size(), MSG_NOSIGNAL);
    if (n <= 0) {
        return n < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK);
    }
    response.remove_prefix(n);
    return !response.empty();
}

static void submit_upload_step(HttpServer& server, ConnID id, HttpConnection& connection) {
    Upload& upload = connection.upload;
    if (upload.in_flight || upload.waiting_reply || upload.ended ||
        !msg_has_room(server.outgoing, PRIORITY_WORK)) {
        return;
    }

    int code;
    Vec* data = nullptr;
    if (connection.fd < 0 || !connection.response.empty()) {
        if (!upload.started) {
            return;
        }
        code = FS_BLOB_ABORT;
        upload.ended = true;
    } else if (!upload.started) {
        if (upload.header_size != upload.header.size()) {
            return;
        }
        data = grab_buff(server.buffers, BUFF_XXS);
        if (!data) {
            connection.response = FAILED;
            return;
        }
        vec_write(data, upload.header.data(), upload.header.size());
        code = FS_BLOB_REQUEST;
        upload.started = true;
    } else if (upload.chunk) {
        code = FS_BLOB_DATA;
        data = upload.chunk;
        upload.chunk = nullptr;
    } else if (connection.request_done) {
        code = FS_BLOB_END;
        upload.ended = true;
    } else {
        return;
    }

    *consume_msg(server.outgoing) = Msg{
        .too = ACTOR_FS, .from = ACTOR_RPC, .reliable = true, .id = id,
        .code = code, .priority = PRIORITY_WORK, .data = data,
    };
    upload.in_flight = true;
}

static void handle_upload_reply(HttpServer& server, Msg& msg) {
    auto it = server.connections.find(msg.id);
    if (it == server.connections.end()) {
        return;
    }
    HttpConnection& connection = it->second;
    Upload& upload = connection.upload;
    if (msg.is_wiped && msg.from == ACTOR_RPC) {
        upload.in_flight = false;
        // The buffer return and terminal reply use separate queues and can arrive in either order.
        upload.waiting_reply = !upload.got_reply &&
                               (msg.code == FS_BLOB_REPLY || msg.code == FS_BLOB_FAILED);
        put_buff(server.buffers, msg.data);
        msg.data = nullptr;
    } else if (msg.from == ACTOR_FS) {
        upload.ended = upload.got_reply = true;
        upload.waiting_reply = false;
        if (connection.fd >= 0 && connection.response.empty()) {
            if (msg.code == FS_BLOB_REPLY && msg.data && msg.data->len == BLOB_PUT_RESPONSE_SIZE) {
                char* bytes = connection.put_response.data();
                memcpy(bytes, PUT_RESPONSE.data(), PUT_RESPONSE.size());
                memcpy(bytes + PUT_RESPONSE.size(), msg.data->b, msg.data->len);
                connection.response = {bytes, connection.put_response.size()};
            } else {
                connection.response = FAILED;
            }
        }
    }
}

static bool update_socket_interest(HttpServer& server, ConnID id, HttpConnection& connection) {
    const Upload& upload = connection.upload;
    uint32_t events = 0;
    if (!connection.response.empty()) {
        events = EPOLLOUT;
    } else if (!connection.request_done && !upload.in_flight && !upload.waiting_reply &&
               !upload.chunk && (upload.started || upload.header_size < upload.header.size())) {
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
            handle_upload_reply(*server, *msg);
            free_vec(msg->data);
            msg->data = nullptr;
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
            if (keep && connection.response.empty() && (event.events & READ_EVENTS)) {
                keep = read_http_request(connection);
            } else if (keep && !connection.response.empty() && (event.events & EPOLLOUT)) {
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
            if (connection.is_upload) {
                submit_upload_step(*server, id, connection);
            }
            if (connection.fd >= 0 && !update_socket_interest(*server, id, connection)) {
                close(connection.fd);
                connection.fd = -1;
            }

            // Keep the request ID until FS has returned its buffer and settled the upload.
            const Upload& upload = connection.upload;
            if (connection.fd < 0 && !upload.in_flight && !upload.waiting_reply &&
                (!upload.started || upload.ended)) {
                put_buff(server->buffers, upload.chunk);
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
        connection.is_upload = post && exact && target == "/social";
        if (parser->upgrade) {
            connection.response = BAD_REQUEST;
        } else if (!connection.is_upload && !(post && exact && target == "/health")) {
            connection.response = NOT_FOUND;
        } else if (!connection.is_upload && parser->content_length >= MAX_REQUEST_BYTES) {
            connection.response = TOO_LARGE;
        } else {
            connection.headers_done = true;
            return 0;
        }
        return static_cast<int>(HPE_PAUSED);
    };
    server->settings.on_body = [](llhttp_t* parser, const char* bytes, size_t size) {
        auto& connection = *static_cast<HttpConnection*>(parser->data);
        if (!connection.is_upload) {
            return 0;
        }
        Upload& upload = connection.upload;

        // HTTP reads may split the shared header or include the first ciphertext bytes.
        if (upload.header_size < upload.header.size()) {
            size_t take = std::min(size, upload.header.size() - upload.header_size);
            memcpy(upload.header.data() + upload.header_size, bytes, take);
            upload.header_size += take;
            bytes += take;
            size -= take;
            if (upload.header_size < upload.header.size()) {
                return 0;
            }
            Request request{};
            if (parse_request(&request, upload.header.data(), upload.header.size()) != 0 ||
                request.kind != REQUEST_BLOB_PUT) {
                connection.response = BAD_REQUEST;
                return -1;
            }
            upload.remaining = request.data.blob.ciphertext_size;
        }

        if (size > upload.remaining) {
            connection.response = BAD_REQUEST;
            return -1;
        }
        if (size) {
            if (!upload.chunk) {
                upload.chunk = grab_buff(connection.buffers, READ_SIZE);
            }
            if (!upload.chunk || !vec_write(upload.chunk, bytes, size)) {
                connection.response = FAILED;
                return -1;
            }
            upload.remaining -= size;
        }
        return 0;
    };
    server->settings.on_message_complete = [](llhttp_t* parser) {
        auto& connection = *static_cast<HttpConnection*>(parser->data);
        connection.request_done = true;
        if (!connection.is_upload) {
            connection.response = OK;
        } else if (connection.upload.header_size != connection.upload.header.size() ||
                   connection.upload.remaining) {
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
