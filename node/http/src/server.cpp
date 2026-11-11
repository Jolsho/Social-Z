/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "sz_node/http.h"
#include "sz_node/utils/shutdown.h"
#include <llhttp.h>
#include <algorithm>
#include <cerrno>
#include <chrono>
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
static constexpr auto CONNECTION_TIMEOUT = std::chrono::seconds(10);
static constexpr std::string_view OK =
    "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 3\r\n\r\nok\n";
static constexpr std::string_view NOT_FOUND =
    "HTTP/1.1 404 Not Found\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";
static constexpr std::string_view BAD_REQUEST =
    "HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";
static constexpr std::string_view TOO_LARGE =
    "HTTP/1.1 413 Content Too Large\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";

struct HttpConnection {
    llhttp_t parser{};
    std::string_view target_left = "/health";
    bool matches_target = true;
    size_t received = 0;
    std::string_view response;
    Clock::time_point deadline = Clock::now() + CONNECTION_TIMEOUT;
};

struct HttpServer {
    Actor* actor;
    size_t max_connections;
    int listener = -1;
    llhttp_settings_t settings{};
    std::unordered_map<int, HttpConnection> connections;
    EventBuffer* events = nullptr;
    MsgBuffer* incoming = nullptr;
    MsgBuffer* outgoing = nullptr;

    ~HttpServer() {
        for (const auto& [fd, connection] : connections) {
            close(fd);
        }
        if (listener >= 0) {
            close(listener);
        }
        delete_event_buffer(events);
        delete_msg_buffer(incoming);
        delete_msg_buffer(outgoing);
    }
};

static bool read_http_request(Actor* actor, int fd, HttpConnection& connection) {
    char bytes[4096];
    size_t available = MAX_REQUEST_BYTES - connection.received;
    ssize_t n = recv(fd, bytes, std::min(available, sizeof(bytes)), 0);
    if (n <= 0) {
        return n < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK);
    }

    connection.received += n;
    llhttp_errno_t result = llhttp_execute(&connection.parser, bytes, n);
    if (result == HPE_OK && connection.received < MAX_REQUEST_BYTES) {
        return true;
    }
    if (result == HPE_OK) {
        connection.response = TOO_LARGE;
    } else if (connection.response.empty()) {
        connection.response = BAD_REQUEST;
    }

    // The probe handles one request per connection. Wait for the reply to become writable.
    EpollEvent event{.events = EPOLLOUT, .fd = fd};
    return ctl_epoll(actor, &event, EPOLL_CTL_MOD) == 0;
}

static bool write_http_response(int fd, HttpConnection& connection) {
    auto& response = connection.response;
    ssize_t n = send(fd, response.data(), response.size(), MSG_NOSIGNAL);
    if (n <= 0) {
        return n < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK);
    }
    response.remove_prefix(n);
    return !response.empty();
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

        // The probe has no actor requests in flight.
        while (Msg* msg = consume_msg(server->incoming)) {
            free_vec(msg->data);
            msg->data = nullptr;
        }
        if (server->incoming->cursor_) {
            update_actor(actor, &server->incoming->cursor_, &server->outgoing->cursor_);
        }

        for (int i = 0; i < server->events->size; i++) {
            const EpollEvent& event = server->events->events[i];
            int fd = event.fd;
            if (fd == server->listener) {
                int client = accept4(fd, nullptr, nullptr, SOCK_NONBLOCK | SOCK_CLOEXEC);
                if (client < 0) {
                    continue;
                }
                EpollEvent read{.events = EPOLLIN | EPOLLRDHUP, .fd = client};
                if (server->connections.size() == server->max_connections ||
                    ctl_epoll(actor, &read, EPOLL_CTL_ADD) != 0) {
                    close(client);
                    continue;
                }
                auto& connection = server->connections.try_emplace(client).first->second;
                llhttp_init(&connection.parser, HTTP_REQUEST, &server->settings);
                connection.parser.data = &connection;
                continue;
            }

            auto it = server->connections.find(fd);
            if (it == server->connections.end()) {
                continue;
            }
            auto& connection = it->second;
            bool keep = !(event.events & (EPOLLERR | EPOLLHUP));
            if (keep && connection.response.empty() && (event.events & (EPOLLIN | EPOLLRDHUP))) {
                keep = read_http_request(actor, fd, connection);
            } else if (keep && (event.events & EPOLLOUT)) {
                keep = write_http_response(fd, connection);
            }
            if (!keep) {
                close(fd);
                server->connections.erase(it);
            }
        }

        auto now = Clock::now();
        for (auto it = server->connections.begin(); it != server->connections.end();) {
            if (it->second.deadline <= now) {
                close(it->first);
                it = server->connections.erase(it);
            } else {
                ++it;
            }
        }
    }
    return nullptr;
}

ActorThread* start_http(Actor* actor, const HttpConfig* config, uint16_t* bound_port) {
    if (!actor || actor->id_ != ACTOR_RPC || !config || !config->max_connections) {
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
    server->listener = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (!server->events || !server->incoming || !server->outgoing || server->listener < 0) {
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
        if (connection.matches_target && connection.target_left.starts_with({bytes, size})) {
            connection.target_left.remove_prefix(size);
        } else {
            connection.matches_target = false;
        }
        return 0;
    };
    server->settings.on_headers_complete = [](llhttp_t* parser) {
        auto& connection = *static_cast<HttpConnection*>(parser->data);
        if (parser->upgrade) {
            connection.response = BAD_REQUEST;
        } else if (parser->content_length >= MAX_REQUEST_BYTES) {
            connection.response = TOO_LARGE;
        } else {
            return 0;
        }
        return static_cast<int>(HPE_PAUSED);
    };
    server->settings.on_message_complete = [](llhttp_t* parser) {
        auto& connection = *static_cast<HttpConnection*>(parser->data);
        bool health = connection.matches_target && connection.target_left.empty() &&
                      llhttp_get_method(parser) == HTTP_POST;
        connection.response = health ? OK : NOT_FOUND;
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
