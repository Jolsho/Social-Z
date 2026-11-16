/*
 * Copyright (c) 2026 Jolsho
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "networker.h"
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

ConnID Networker::attach(int fd, const Key& remote, bool initiator) {
    if (fd < 0) {
        return 0;
    }
    ConnID id = 1;
    while (id < connections_.size()) {
        const Connection& slot = connections_[id];
        bool pending = std::any_of(slot.requests.begin(), slot.requests.end(),
            [](const RequestContext& request) { return request.waiting_for_storage; });
        if (slot.fd < 0 && !pending) {
            break;
        }
        ++id;
    }
    int flags = fcntl(fd, F_GETFL);
    if (!buffers_ || !events_ || !incoming_ || !outgoing_ || id == connections_.size() || flags < 0 ||
        fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) {
        close(fd);
        return 0;
    }

    Connection& conn = connections_[id];
    conn.fd = fd;
    conn.initiator = initiator;
    conn.remote = remote;
    conn.requests = {};
    conn.next_generation = REQUEST_SLOTS;
    if (auth_session_keys(&conn.rx, &conn.tx, &identity_, &remote, !initiator) != 0 ||
        crypto_kx_keypair(conn.handshake.pub.b, conn.handshake.priv.b) != 0 ||
        !watch(conn, EPOLL_CTL_ADD, false) ||
        (initiator && !queue_frame(conn, ACTOR_P2P, 0, conn.handshake.pub.b, KEY_SIZE))) {
        close_connection(conn);
        return 0;
    }
    return id;
}

void Networker::close_connection(Connection& conn) {
    close(conn.fd);
    for (RequestContext& request : conn.requests) {
        // Keep a storage correlation slot reserved until the actor replies.
        if (request.handler != HandlerID::None && !request.waiting_for_storage) {
            finish_request(request, RequestResult::Disconnected);
        }
    }
    for (Packet& packet : conn.writes) {
        put_buff(buffers_, packet.buff_);
    }
    put_buff(buffers_, conn.reader.buff_);
    sodium_memzero(&conn.rx, sizeof(conn.rx));
    sodium_memzero(&conn.tx, sizeof(conn.tx));
    sodium_memzero(&conn.handshake, sizeof(conn.handshake));
    conn.fd = -1;
    conn.ready = false;
    conn.writes.clear();
    conn.reader = Packet{};
}

bool Networker::queue_frame(Connection& conn, PktCode code, PeerRequestID request,
                            const void* body, size_t size) {
    constexpr size_t WRITE_CAP = 16;
    if (!size || size > Packet::MAX_LEN || conn.writes.size() == WRITE_CAP) {
        return false;
    }

    Packet packet(grab_buff(buffers_, size));
    if (!packet.buff_) {
        return false;
    }
    vec_write(packet.buff_, body, size);
    packet.set_len(size);
    packet.set_key(identity_.pub);
    packet.set_version(PEER_VERSION);
    packet.set_code(code);
    packet.set_too(ACTOR_P2P);
    packet.set_request_id(request);

    if (packet.encrypt_body(conn.tx) != 0 ||
        (conn.writes.empty() && !watch(conn, EPOLL_CTL_MOD, true))) {
        put_buff(buffers_, packet.buff_);
        return false;
    }
    conn.writes.push_back(packet);
    return true;
}

bool Networker::finish_handshake(Connection& conn) {
    const Vec& body = *conn.reader.buff_;
    PktCode code;
    conn.reader.get_code(&code);
    if (code != ACTOR_P2P || conn.reader.request_id() || body.len != KEY_SIZE) {
        return false;
    }

    // The acceptor queues its reply under the static keys before installing the session keys.
    if (!conn.initiator && !queue_frame(conn, ACTOR_P2P, 0, conn.handshake.pub.b, KEY_SIZE)) {
        return false;
    }
    auto exchange = conn.initiator ? crypto_kx_client_session_keys : crypto_kx_server_session_keys;
    conn.ready = exchange(conn.rx.b, conn.tx.b, conn.handshake.pub.b,
                          conn.handshake.priv.b, body.b) == 0;
    sodium_memzero(&conn.handshake, sizeof(conn.handshake));
    return conn.ready;
}

bool Networker::read_frame(Connection& conn) {
    Packet& packet = conn.reader;
    while (true) {
        bool prefix = packet.prefix_cursor_ < Packet::PREFIX_LEN;
        uint64_t size = Packet::PREFIX_LEN;
        if (!prefix) {
            packet.get_len(&size);
            if (!size || size > Packet::MAX_LEN) {
                return false;
            }
            if (!packet.buff_) {
                packet.buff_ = grab_buff(buffers_, size);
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

    Key sender;
    Actors destination;
    uint64_t version;
    packet.get_key(&sender);
    packet.get_too(&destination);
    packet.get_version(&version);
    bool valid = memcmp(sender.b, conn.remote.b, KEY_SIZE) == 0 &&
        destination == ACTOR_P2P && version == PEER_VERSION &&
        packet.decrypt_body(conn.rx) == 0 &&
        (conn.ready ? dispatch_frame(conn) : finish_handshake(conn));

    put_buff(buffers_, packet.buff_);
    packet = Packet{};
    return valid;
}

bool Networker::write_frame(Connection& conn) {
    if (conn.writes.empty()) {
        return true;
    }

    Packet& packet = conn.writes.front();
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

    put_buff(buffers_, packet.buff_);
    conn.writes.pop_front();
    return !conn.writes.empty() || watch(conn, EPOLL_CTL_MOD, false);
}

}
