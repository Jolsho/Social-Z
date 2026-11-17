/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "connection.h"
#include "request.h"
#include "response.h"
#include "storage.h"
#include "sz_node/http.h"
#include "sz_node/utils/shutdown.h"
#include <csignal>
#include <memory>
#include <netinet/in.h>
#include <new>
#include <sys/socket.h>
#include <unistd.h>
#include <unordered_map>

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
                submit_blob_step(server->buffers, server->outgoing, id, connection);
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
