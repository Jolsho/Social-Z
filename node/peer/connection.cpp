/*
 * Copyright (c) 2026 Jolsho
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "connection.h"
#include "networker.h"
#include "sockets.h"
#include "sz_common/crypto.h"
#include <algorithm>
#include <cerrno>
#include <fcntl.h>
#include <sodium.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <unistd.h>

namespace peer {

constexpr uint64_t PEER_VERSION = 1;
constexpr size_t WRITE_CAP = 16;

bool ready(const Networker& net, ConnID id) {
    return id && id < net.connections_.size() && net.connections_[id].ready;
}

static bool watch(Networker& net, Connection& conn, int op, bool writable) {
    EpollEvent event{
        .events = static_cast<uint32_t>((conn.read_paused ? 0 : EPOLLIN) |
                                         (writable ? EPOLLOUT : 0)),
        .fd = conn.fd,
        .tag = static_cast<uint32_t>(&conn - net.connections_.data()),
    };
    return ctl_epoll(&net.actor_, &event, op) == 0;
}

bool set_read_paused(Networker& net, Connection& conn, bool paused) {
    conn.read_paused = paused;
    return watch(net, conn, EPOLL_CTL_MOD, !conn.writes.empty());
}

static ConnID attach_socket(Networker& net, int fd, const Key* remote, bool initiator) {
    if (fd < 0) {
        return 0;
    }
    ConnID id = 1;
    while (id < net.connections_.size()) {
        const Connection& slot = net.connections_[id];
        bool pending = std::any_of(slot.requests.begin(), slot.requests.end(),
            [](const RequestContext& request) { return request.handler != HandlerID::None; });
        if (slot.fd < 0 && !pending) {
            break;
        }
        ++id;
    }
    int flags = fcntl(fd, F_GETFL);
    if (!net.buffers_ || !net.events_ || !net.incoming_ || !net.outgoing_ ||
        id == net.connections_.size() || flags < 0 ||
        fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) {
        close(fd);
        return 0;
    }

    Connection& conn = net.connections_[id];
    conn.fd = fd;
    conn.initiator = initiator;
    conn.remote = remote ? *remote : Key{};
    conn.handshake_deadline = Clock::now() + std::chrono::seconds(5);
    conn.requests = {};
    conn.next_generation = REQUEST_SLOTS;
    if ((remote && auth_session_keys(&conn.rx, &conn.tx, &net.identity_, remote, !initiator) != 0) ||
        crypto_kx_keypair(conn.handshake.pub.b, conn.handshake.priv.b) != 0 ||
        !watch(net, conn, EPOLL_CTL_ADD, false) ||
        (initiator && !queue_frame(net, conn, ACTOR_P2P, 0, conn.handshake.pub.b, KEY_SIZE))) {
        close_connection(net, conn);
        return 0;
    }
    return id;
}

ConnID attach(Networker& net, int fd, const Key& remote, bool initiator) {
    return attach_socket(net, fd, &remote, initiator);
}

ConnID attach_incoming(Networker& net, int fd) {
    return attach_socket(net, fd, nullptr, false);
}

void close_connection(Networker& net, Connection& conn) {
    close(conn.fd);
    for (RequestContext& request : conn.requests) {
        // A streaming handler settles its storage session even after the socket closes.
        if (request.handler != HandlerID::None && !request.waiting_for_storage &&
            !request_handler(request.handler).poll) {
            finish_request(request, RequestResult::Disconnected);
        }
    }
    for (FrameWrite& write : conn.writes) {
        if (!write.sent) {
            put_buff(net.buffers_, write.packet.buff_);
        }
    }
    put_buff(net.buffers_, conn.reader.buff_);
    sodium_memzero(&conn.rx, sizeof(conn.rx));
    sodium_memzero(&conn.tx, sizeof(conn.tx));
    sodium_memzero(&conn.handshake, sizeof(conn.handshake));
    conn.fd = -1;
    conn.ready = false;
    conn.connecting = false;
    conn.read_paused = false;
    conn.writes.clear();
    conn.reader = Packet{};
}

static bool enqueue_frame(Networker& net, Connection& conn, PktCode code, PeerRequestID request,
                          Vec* body, bool* sent) {
    if (conn.writes.empty() && !watch(net, conn, EPOLL_CTL_MOD, true)) {
        return false;
    }

    Packet packet(body);
    packet.set_len(body->len);
    packet.set_key(net.identity_.pub);
    packet.set_version(PEER_VERSION);
    packet.set_code(code);
    packet.set_too(ACTOR_P2P);
    packet.set_request_id(request);

    if (packet.encrypt_body(conn.tx) != 0) {
        return false;
    }
    conn.writes.push_back({packet, sent});
    return true;
}

bool queue_frame(Networker& net, Connection& conn, PktCode code, PeerRequestID request,
                 const void* body, size_t size) {
    if (!size || size > Packet::MAX_LEN || conn.writes.size() == WRITE_CAP) {
        return false;
    }
    Vec* buffer = grab_buff(net.buffers_, size);
    if (!buffer) {
        return false;
    }
    vec_write(buffer, body, size);
    if (enqueue_frame(net, conn, code, request, buffer, nullptr)) {
        return true;
    }
    put_buff(net.buffers_, buffer);
    return false;
}

bool queue_frame(Networker& net, Connection& conn, PktCode code, PeerRequestID request,
                 Vec& body, bool& sent) {
    if (!body.len || body.len > body.cap || body.len > Packet::MAX_LEN) {
        return false;
    }
    return conn.writes.size() < WRITE_CAP && enqueue_frame(net, conn, code, request, &body, &sent);
}

static bool authenticate_frame(Networker& net, Connection& conn, Packet& packet) {
    Key sender;
    packet.get_key(&sender);
    if (key_is_zero(&conn.remote)) {
        // An accepted TCP socket proves its peer's identity with its first frame.
        if (!trusted_peer(net, sender) ||
            auth_session_keys(&conn.rx, &conn.tx, &net.identity_, &sender, true) != 0 ||
            packet.decrypt_body(conn.rx) != 0) {
            return false;
        }
        conn.remote = sender;
        return true;
    }

    return memcmp(sender.b, conn.remote.b, KEY_SIZE) == 0 && packet.decrypt_body(conn.rx) == 0;
}

static bool finish_handshake(Networker& net, Connection& conn) {
    const Vec& body = *conn.reader.buff_;
    PktCode code;
    conn.reader.get_code(&code);
    if (code != ACTOR_P2P || conn.reader.request_id() || body.len != KEY_SIZE) {
        return false;
    }

    // The acceptor queues its reply under the static keys before installing the session keys.
    if (!conn.initiator && !queue_frame(net, conn, ACTOR_P2P, 0, conn.handshake.pub.b, KEY_SIZE)) {
        return false;
    }
    auto exchange = conn.initiator ? crypto_kx_client_session_keys : crypto_kx_server_session_keys;
    conn.ready = exchange(conn.rx.b, conn.tx.b, conn.handshake.pub.b,
                          conn.handshake.priv.b, body.b) == 0;
    sodium_memzero(&conn.handshake, sizeof(conn.handshake));
    return conn.ready;
}

bool read_frame(Networker& net, Connection& conn) {
    Packet& packet = conn.reader;
    while (true) {
        bool prefix = packet.prefix_cursor_ < Packet::PREFIX_LEN;
        uint64_t size = Packet::PREFIX_LEN;
        if (!prefix) {
            packet.get_len(&size);
            if (!size || size > Packet::MAX_LEN || (!conn.ready && size != KEY_SIZE)) {
                return false;
            }
            if (!packet.buff_) {
                packet.buff_ = grab_buff(net.buffers_, size);
                if (!packet.buff_) {
                    return false;
                }
            }
            if (packet.body_cursor_ == size) {
                break;
            }
        }

        auto& cursor = prefix ? packet.prefix_cursor_ : packet.body_cursor_;
        uint8_t* bytes = prefix ? packet.get_prefix_cursor() : packet.get_body_cursor();
        ssize_t n = recv(conn.fd, bytes, size - cursor, 0);
        if (n > 0) {
            cursor += n;
        } else if (n < 0 && errno == EINTR) {
            continue;
        } else {
            return n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK);
        }
    }

    Actors destination;
    uint64_t version;
    packet.get_too(&destination);
    packet.get_version(&version);
    bool valid = destination == ACTOR_P2P && version == PEER_VERSION &&
        authenticate_frame(net, conn, packet) &&
        (conn.ready ? dispatch_frame(net, conn) : finish_handshake(net, conn));

    put_buff(net.buffers_, packet.buff_);
    packet = Packet{};
    return valid;
}

bool write_frame(Networker& net, Connection& conn) {
    if (conn.connecting) {
        int error;
        socklen_t size = sizeof(error);
        if (getsockopt(conn.fd, SOL_SOCKET, SO_ERROR, &error, &size) != 0 || error != 0) {
            return false;
        }
        conn.connecting = false;
    }
    if (conn.writes.empty()) {
        return true;
    }

    FrameWrite& write = conn.writes.front();
    Packet& packet = write.packet;
    uint64_t size;
    packet.get_len(&size);
    while (packet.prefix_cursor_ < Packet::PREFIX_LEN || packet.body_cursor_ < size) {
        bool prefix = packet.prefix_cursor_ < Packet::PREFIX_LEN;
        auto& cursor = prefix ? packet.prefix_cursor_ : packet.body_cursor_;
        const uint8_t* bytes = prefix ? packet.get_prefix_cursor() : packet.get_body_cursor();
        uint64_t end = prefix ? Packet::PREFIX_LEN : size;
        ssize_t n = send(conn.fd, bytes, end - cursor, MSG_NOSIGNAL);
        if (n > 0) {
            cursor += n;
        } else if (n < 0 && errno == EINTR) {
            continue;
        } else {
            return n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK);
        }
    }

    if (write.sent) {
        *write.sent = true;
    } else {
        put_buff(net.buffers_, packet.buff_);
    }
    conn.writes.pop_front();
    return !conn.writes.empty() || watch(net, conn, EPOLL_CTL_MOD, false);
}

}
