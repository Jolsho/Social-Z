/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "connection.h"
#include "request.h"
#include "response.h"
#include "storage.h"
#include "transport.h"
#include "sz_node/http.h"
#include "sz_node/utils/shutdown.h"
#include <arpa/inet.h>
#include <csignal>
#include <fcntl.h>
#include <memory>
#include <new>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <sys/socket.h>
#include <unistd.h>
#include <unordered_map>

struct HttpServer {
    Actor* actor;
    size_t max_connections;
    int listener = -1;
    int site_root = -1;
    SSL_CTX* tls = nullptr;
    ConnID next_id = 0;
    llhttp_settings_t settings{};
    std::unordered_map<ConnID, HttpConnection> connections;
    BufferStore* buffers = nullptr;
    EventBuffer* events = nullptr;
    MsgBuffer* incoming = nullptr;
    MsgBuffer* outgoing = nullptr;

    ~HttpServer() {
        for (auto& [id, connection] : connections) {
            close_http_socket(connection);
            put_buff(buffers, connection.blob.upload_buffer);
            put_buff(buffers, connection.download_chunk);
        }
        SSL_CTX_free(tls);
        if (site_root >= 0) {
            close(site_root);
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

static uint32_t socket_interest(const HttpConnection& connection) {
    if (connection.tls_wait) {
        return connection.tls_wait;
    }
    if (has_http_output(connection)) {
        return EPOLLOUT;
    }

    const BlobRequestState& blob = connection.blob;
    bool put_ready = blob.kind == REQUEST_BLOB_PUT && blob.header_size == blob.header_limit;
    bool buffer_full = blob.kind == REQUEST_BLOB_PUT && blob.upload_buffer &&
        blob.upload_buffer->len == blob.upload_buffer->cap;
    if (!connection.request_done && !blob.in_flight && !blob.waiting_reply &&
        !buffer_full && (blob.started || !put_ready)) {
        return READ_EVENTS;
    }
    return 0;
}

static bool update_socket_interest(HttpServer& server, ConnID id, HttpConnection& connection) {
    uint32_t events = socket_interest(connection);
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
    // OpenSSL and sendfile can raise SIGPIPE. Block it only on this actor thread.
    sigset_t signals;
    sigemptyset(&signals);
    sigaddset(&signals, SIGPIPE);
    pthread_sigmask(SIG_BLOCK, &signals, nullptr);

    bool buffered_input = false;
    while (!should_shutdown()) {
        poll_actor(actor, server->events, server->incoming, server->outgoing, buffered_input ? 0 : 100);
        buffered_input = false;
        if (server->events->size < 0) {
            sz_shutdown();
            break;
        }
        if (should_shutdown()) {
            break;
        }

        while (Msg* msg = consume_msg(server->incoming)) {
            auto it = server->connections.find(msg->id);
            if (it != server->connections.end()) {
                handle_blob_reply(server->buffers, it->second, *msg);
            }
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
                SSL* tls = server->tls ? SSL_new(server->tls) : nullptr;
                if (server->tls && (!tls || SSL_set_fd(tls, client) != 1)) {
                    SSL_free(tls);
                    close(client);
                    continue;
                }
                do {
                    ++server->next_id;
                } while (!server->next_id || server->connections.contains(server->next_id));
                ConnID id = server->next_id;
                EpollEvent read{.events = READ_EVENTS, .fd = client, .tag = id};
                if (ctl_epoll(actor, &read, EPOLL_CTL_ADD) != 0) {
                    SSL_free(tls);
                    close(client);
                    continue;
                }
                auto& connection = server->connections.try_emplace(id).first->second;
                connection.fd = client;
                connection.tls = tls;
                connection.site_root = server->site_root;
                connection.buffers = server->buffers;
                if (tls) {
                    SSL_set_accept_state(tls);
                }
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
            uint32_t wanted = socket_interest(connection);
            if (keep && (event.events & wanted)) {
                HttpIo operation = connection.tls_wait ? connection.tls_io :
                    wanted == EPOLLOUT ? HttpIo::Write : HttpIo::Read;
                switch (operation) {
                    case HttpIo::Read: keep = read_http_request(connection); break;
                    case HttpIo::Write: keep = write_http_response(connection); break;
                    case HttpIo::Shutdown: keep = shutdown_http_socket(connection); break;
                }
            }
            if (!keep) {
                close_http_socket(connection);
            }
        }

        auto now = Clock::now();
        for (auto it = server->connections.begin(); it != server->connections.end();) {
            auto& [id, connection] = *it;
            if (connection.fd >= 0 && connection.deadline <= now) {
                close_http_socket(connection);
            }
            // OpenSSL can have plaintext ready even when epoll has no unread socket bytes.
            if (connection.tls && !connection.tls_wait &&
                socket_interest(connection) == READ_EVENTS && SSL_pending(connection.tls) > 0) {
                if (!read_http_request(connection)) {
                    close_http_socket(connection);
                }
                buffered_input = true;
            }
            if (connection.is_blob) {
                submit_blob_step(server->buffers, server->outgoing, id, connection);
            }
            if (connection.fd >= 0 && !update_socket_interest(*server, id, connection)) {
                close_http_socket(connection);
            }

            // Keep the request ID until FS has returned its buffer and settled the blob.
            const BlobRequestState& blob = connection.blob;
            if (connection.fd < 0 && !blob.in_flight && !blob.waiting_reply &&
                (!blob.started || blob.ended)) {
                put_buff(server->buffers, blob.upload_buffer);
                put_buff(server->buffers, connection.download_chunk);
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
        config->max_connections > UINT16_MAX || (config->tls_cert == nullptr) != (config->tls_key == nullptr)) {
        return nullptr;
    }
    sockaddr_in addr{.sin_family = AF_INET, .sin_port = htons(config->port),
                     .sin_addr = {htonl(INADDR_LOOPBACK)}};
    if ((config->bind_ip && inet_pton(AF_INET, config->bind_ip, &addr.sin_addr) != 1) ||
        (!config->tls_cert && ntohl(addr.sin_addr.s_addr) >> 24 != 127)) {
        return nullptr;
    }

    auto server = std::unique_ptr<HttpServer>(
        new (std::nothrow) HttpServer{.actor = actor, .max_connections = config->max_connections});
    auto thread = std::unique_ptr<ActorThread>(new (std::nothrow) ActorThread{});
    if (!server || !thread) {
        return nullptr;
    }
    if (config->static_dir) {
        server->site_root = open(config->static_dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (server->site_root < 0) {
            return nullptr;
        }
    }
    if (config->tls_cert) {
        server->tls = SSL_CTX_new(TLS_server_method());
        if (!server->tls) {
            return nullptr;
        }
        // Service startup has no interactive passphrase prompt.
        SSL_CTX_set_default_passwd_cb(server->tls, [](char*, int, int, void*) { return 0; });
        if (!SSL_CTX_set_min_proto_version(server->tls, TLS1_2_VERSION) ||
            SSL_CTX_use_certificate_chain_file(server->tls, config->tls_cert) != 1 ||
            SSL_CTX_use_PrivateKey_file(server->tls, config->tls_key, SSL_FILETYPE_PEM) != 1 ||
            SSL_CTX_check_private_key(server->tls) != 1) {
            ERR_print_errors_fp(stderr);
            return nullptr;
        }
        SSL_CTX_set_options(server->tls, SSL_OP_NO_RENEGOTIATION | SSL_OP_ENABLE_KTLS);
        SSL_CTX_set_mode(server->tls, SSL_MODE_ENABLE_PARTIAL_WRITE);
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

    init_http_request_settings(server->settings);

    if (pthread_create(&thread->t, nullptr, poll_http, server.get()) != 0) {
        return nullptr;
    }
    server.release();
    if (bound_port) {
        *bound_port = ntohs(addr.sin_port);
    }
    return thread.release();
}
