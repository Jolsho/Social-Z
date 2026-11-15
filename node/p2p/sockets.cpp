/*
 * Copyright (c) 2026 Jolsho
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "sz_node/actor.h"
#include "connection.h"
#include "manager.h"
#include "sodium/crypto_kx.h"
#include "sz_common/crypto.h"
#include "sz_node/utils/error.h"
#include <arpa/inet.h>
#include <cerrno>
#include <netinet/in.h>
#include <sys/epoll.h>


ConnID P2P::add_socket(int sock_fd, const Key pubkey, bool is_inbound) {
    ConnID id = 1;
    while (id < connections_.size() &&
           (connections_[id].status_ != conn::Status::Dead ||
            !connections_[id].direct_packets_.empty() || connections_[id].admitting_offer_)) {
        ++id;
    }
    if (id == connections_.size()) {
        close(sock_fd);
        return 0;
    }

    Connection& conn = connections_[id];
    int flags = fcntl(sock_fd, F_GETFL, 0);
    if (flags < 0 || fcntl(sock_fd, F_SETFL, flags | O_NONBLOCK) < 0 ||
        crypto_kx_keypair(conn.keys_.session_.pub.b, conn.keys_.session_.priv.b) != 0 ||
        (!is_inbound && auth_session_keys(&conn.keys_.rx_, &conn.keys_.tx_,
                                         &keys_, &pubkey, false) != 0)) {
        close(sock_fd);
        conn::clear(conn);
        return 0;
    }

    uint32_t events = EPOLLIN | EPOLLET;
    if (!is_inbound) {
        events |= EPOLLOUT;
    }
    EpollEvent event{.events = events, .fd = sock_fd, .tag = id};
    if (ctl_epoll(chans_, &event, EPOLL_CTL_ADD) < 0) {
        close(sock_fd);
        conn::clear(conn);
        return 0;
    }

    conn.fd_ = sock_fd;
    conn.id_ = id;
    conn.events_ = events;
    conn.outbound_ = !is_inbound;
    conn.status_ = is_inbound ? conn::Status::CryptoSynAck : conn::Status::CryptoSyn;
    conn.deadline_ = std::chrono::steady_clock::now() + std::chrono::seconds(NEGOTIATION_TIMEOUT);
    if (!is_inbound) {
        conn.keys_.remote_auth_ = pubkey;
        key_to_conn_[pubkey] = id;
    }
    return id;
}

void P2P::remove_socket(ConnID id) {
    if (!id || id >= connections_.size()) {
        return;
    }
    Connection& conn = connections_[id];
    if (conn.status_ == conn::Status::Dead) {
        return;
    }

    for (auto& request : conn.requests_) {
        if (request.offer) {
            request.offer->phase = OutboxPhase::Retry;
        }
    }

    close(conn.fd_);
    auto peer = key_to_conn_.find(conn.keys_.remote_auth_);
    if (peer != key_to_conn_.end() && peer->second == id) {
        key_to_conn_.erase(peer);
    }

    conn::clear(conn);
    put_buff(buffers_, conn.rpkt_.buff_);
    put_buff(buffers_, conn.wpkt_.buff_);
    conn.rpkt_.buff_ = nullptr;
    conn.wpkt_.buff_ = nullptr;
    conn.wpkt_.wipe();

    // The poll loop returns direct buffers when the actor has room.
    for (const int mid: conn.pending_ids_) {
        messenger_.next(mid);
    }
    conn.pending_ids_.clear();
}

static int dial(const char* ip, uint16_t port) {
    // Try IPv4 first
    sockaddr_in server_addr{};
    if (inet_pton(AF_INET, ip, &server_addr.sin_addr) == 1) {
        int sock = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
        if (sock < 0) return -1;

        server_addr.sin_family = AF_INET;
        server_addr.sin_port = htons(port);

        if (connect(sock, (sockaddr*)&server_addr, sizeof(server_addr)) < 0 && errno != EINPROGRESS) {
            close(sock);
            return -1;
        }
        return sock;
    }

    // Try IPv6
    sockaddr_in6 server_addr6{};
    if (inet_pton(AF_INET6, ip, &server_addr6.sin6_addr) == 1) {
        int sock = socket(AF_INET6, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
        if (sock < 0) return -1;

        server_addr6.sin6_family = AF_INET6;
        server_addr6.sin6_port = htons(port);

        if (connect(sock, (sockaddr*)&server_addr6, sizeof(server_addr6)) < 0 && errno != EINPROGRESS) {
            close(sock);
            return -1;
        }
        return sock;
    }

    // Invalid IP string
    return -1;
}

std::optional<Error> P2P::connect(
    Key& pubkey,
    ConnID* id
) {
    auto it = citizens_.map_.find(pubkey);
    if (it == citizens_.map_.end()) {
        return Error{ 
            .r = -1,
            .key = pubkey,
            .msg = "connect() :: Not a citizen"
        };
    }
    Citizen& citizen = it->second;

    if (!citizen.is_trustworthy()) {
        return Error{ 
            .r = -1,
            .key = pubkey,
            .msg = "connect() :: Not Trustworthy Citizen"
        };
    }

    auto existing = key_to_conn_.find(pubkey);
    if (existing != key_to_conn_.end()) {
        *id = existing->second;
        return std::nullopt;
    }

    int fd = dial(citizen.ip_v4, citizen.port_);
    if (fd == -1) {
        return Error{ 
            .r = -1,
            .code = E_INTERNAL,
            .key = pubkey,
            .msg = "connect() :: Failed Dial"
        };
    }

    *id = 0;
    *id = add_socket(fd, pubkey, false);
    if (*id == 0) {
        return Error{ 
            .r = -1,
            .code = E_INTERNAL,
            .key = pubkey,
            .msg = "connect() :: Failed Add Socket"
        };
    }

    // START NEGOTIATION PROCESS
    Connection& c = connections_[*id];
    Error e = conn::syn(c, *this);
    if (is_err(&e)) {
        remove_socket(*id);
        return e;
    }

    return std::nullopt;
}
