/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "sz_node/http.h"
#include "sz_node/sz.h"
#include <cassert>
#include <netinet/in.h>
#include <string>
#include <string_view>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <unistd.h>

static int connect_http(uint16_t port) {
    int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    assert(fd >= 0);
    timeval timeout{.tv_sec = 2};
    assert(setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) == 0);
    sockaddr_in addr{.sin_family = AF_INET, .sin_port = htons(port),
                     .sin_addr = {htonl(INADDR_LOOPBACK)}};
    assert(connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0);
    return fd;
}

static void send_request(int fd, std::string_view bytes) {
    while (!bytes.empty()) {
        ssize_t n = send(fd, bytes.data(), bytes.size(), MSG_NOSIGNAL);
        assert(n > 0);
        bytes.remove_prefix(n);
    }
}

static std::string read_response(int fd) {
    std::string response;
    char bytes[128];
    for (;;) {
        ssize_t n = recv(fd, bytes, sizeof(bytes), 0);
        assert(n >= 0);
        if (n == 0) {
            close(fd);
            return response;
        }
        response.append(bytes, n);
    }
}

static void check_socket_event_tag(Actor* actor) {
    int pair[2];
    assert(socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, pair) == 0);
    EpollEvent event{.events = EPOLLIN, .fd = pair[0], .tag = 42};
    assert(ctl_epoll(actor, &event, EPOLL_CTL_ADD) == 0);
    event.tag = 43;
    assert(ctl_epoll(actor, &event, EPOLL_CTL_MOD) == 0);
    assert(write(pair[1], "x", 1) == 1);

    EventBuffer* events = new_event_buffer(2);
    MsgBuffer* incoming = new_msg_buffer(2);
    MsgBuffer* outgoing = new_msg_buffer(2);
    assert(events && incoming && outgoing);
    poll_actor(actor, events, incoming, outgoing, 1000);
    assert(events->size == 1);
    assert(events->events[0].fd == pair[0] && events->events[0].tag == 43);
    close(pair[0]);
    close(pair[1]);
    delete_event_buffer(events);
    delete_msg_buffer(incoming);
    delete_msg_buffer(outgoing);
}

int main() {
    SZT* node = new_sz();
    assert(node);
    ActorConfig config = default_actor_config(ACTOR_RPC, 8);
    Actor* rpc = new_actor(node, &config);
    assert(rpc);
    check_socket_event_tag(rpc);

    HttpConfig http{.max_connections = 2};
    uint16_t port = 0;
    ActorThread* thread = start_http(rpc, &http, &port);
    assert(thread && port);

    constexpr std::string_view probe = "POST /health HTTP/1.1\r\nHost: localhost\r\n\r\n";
    int slow = connect_http(port);
    send_request(slow, "POST /he");

    int fast = connect_http(port);
    send_request(fast, probe);
    assert(read_response(fast).ends_with("\r\n\r\nok\n"));

    send_request(slow, "alth HTTP/1.1\r\nHost: localhost\r\nContent-Length: 4\r\n\r\nab");
    int abandoned = connect_http(port);
    send_request(abandoned, "POST /he");
    int refused = connect_http(port);
    assert(read_response(refused).empty());

    // Reading EOF confirms that the server has closed the incomplete request.
    assert(shutdown(abandoned, SHUT_WR) == 0);
    assert(read_response(abandoned).empty());
    fast = connect_http(port);
    send_request(fast, probe);
    assert(read_response(fast).starts_with("HTTP/1.1 200 OK\r\n"));

    send_request(slow, "cd");
    assert(shutdown(slow, SHUT_WR) == 0);
    assert(read_response(slow).starts_with("HTTP/1.1 200 OK\r\n"));

    int oversized = connect_http(port);
    send_request(oversized, "POST /health HTTP/1.1\r\nHost: localhost\r\n"
                            "Content-Length: 65536\r\n\r\n");
    assert(read_response(oversized).starts_with("HTTP/1.1 413 "));

    int chunked = connect_http(port);
    send_request(chunked, "POST /health HTTP/1.1\r\nHost: localhost\r\n"
                          "Transfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n");
    assert(read_response(chunked).starts_with("HTTP/1.1 200 OK\r\n"));

    int unknown = connect_http(port);
    send_request(unknown, "POST /unknown HTTP/1.1\r\nHost: localhost\r\n\r\n");
    assert(read_response(unknown).starts_with("HTTP/1.1 404 "));

    stop(node);
    wait_on_actor_thread(thread);
    delete thread;
    delete_sz(node);
}
