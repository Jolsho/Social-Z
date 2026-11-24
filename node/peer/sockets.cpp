/*
 * Copyright (c) 2026 Jolsho
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "sockets.h"
#include "networker.h"
#include "sz_common/crypto.h"
#include <arpa/inet.h>
#include <cerrno>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <unistd.h>

namespace peer {

bool listen_peer(Networker& net, const char* bind_ip, uint16_t& port) {
    if (!net.events_ || net.listener_ >= 0) {
        return false;
    }

    sockaddr_in address{.sin_family = AF_INET, .sin_port = htons(port),
                        .sin_addr = {htonl(INADDR_LOOPBACK)}};
    if (bind_ip && inet_pton(AF_INET, bind_ip, &address.sin_addr) != 1) {
        return false;
    }

    int fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        return false;
    }

    socklen_t size = sizeof(address);
    EpollEvent event{.events = EPOLLIN, .fd = fd};
    if (bind(fd, reinterpret_cast<sockaddr*>(&address), size) != 0 ||
        listen(fd, SOMAXCONN) != 0 ||
        getsockname(fd, reinterpret_cast<sockaddr*>(&address), &size) != 0 ||
        ctl_epoll(&net.actor_, &event, EPOLL_CTL_ADD) != 0) {
        close(fd);
        return false;
    }

    net.listener_ = fd;
    port = ntohs(address.sin_port);
    return true;
}

void accept_peer(Networker& net) {
    int fd = accept4(net.listener_, nullptr, nullptr, SOCK_NONBLOCK | SOCK_CLOEXEC);
    if (fd >= 0) {
        attach_incoming(net, fd);
    }
}

bool trusted_peer(const Networker& net, const Key& key) {
    return net.peers_.contains(key);
}

void trust_peer(Networker& net, const Key& key) {
    net.peers_.try_emplace(key);
}

bool set_peer_address(Networker& net, const Key& key, const char* address, uint16_t port) {
    sockaddr_in endpoint{.sin_family = AF_INET, .sin_port = htons(port)};
    if (!address || !port || inet_pton(AF_INET, address, &endpoint.sin_addr) != 1) {
        return false;
    }

    net.peers_.insert_or_assign(key, endpoint);
    return true;
}

ConnID connect_peer(Networker& net, const Key& key) {
    if (key_is_zero(&key)) {
        return 0;
    }

    ConnID pending = 0;
    for (ConnID id = 1; id < net.connections_.size(); ++id) {
        const Connection& conn = net.connections_[id];
        if (conn.fd >= 0 && memcmp(conn.remote.b, key.b, KEY_SIZE) == 0) {
            if (conn.ready) {
                return id;
            }
            pending = id;
        }
    }
    if (pending) {
        return pending;
    }

    if (key == net.identity_.pub) {
        // Both ends use the ordinary peer handlers without adding this node to its trust list.
        int sockets[2];
        if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sockets) != 0) {
            return 0;
        }
        ConnID id = attach(net, sockets[0], key, true);
        if (!id) {
            close(sockets[1]);
            return 0;
        }
        if (!attach(net, sockets[1], key, false)) {
            close_connection(net, net.connections_[id]);
            return 0;
        }
        return id;
    }

    auto peer = net.peers_.find(key);
    if (peer == net.peers_.end() || !peer->second.sin_port) {
        return 0;
    }
    int fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        return 0;
    }

    const auto& address = peer->second;
    int result = connect(fd, reinterpret_cast<const sockaddr*>(&address), sizeof(address));
    if (result != 0 && errno != EINPROGRESS) {
        close(fd);
        return 0;
    }

    ConnID id = attach(net, fd, key, true);
    if (id) {
        net.connections_[id].connecting = result != 0;
    }
    return id;
}

}
