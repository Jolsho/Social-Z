/*
 * Copyright (c) 2026 Jolsho
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include <cerrno>
#include <sys/socket.h>
#include <unistd.h>
#include "connection.h"
#include "pkt.h"

void conn::clear(Connection& conn) {
    conn.fd_ = -1;
    conn.id_ = 0;
    memset(&conn.keys_.remote_auth_, 0, KEY_SIZE);
    memset(&conn.keys_.remote_session_, 0, KEY_SIZE);
    memset(&conn.keys_.session_, 0, sizeof(conn.keys_.session_));
    memset(&conn.keys_.rx_, 0, KEY_SIZE);
    memset(&conn.keys_.tx_, 0, KEY_SIZE);
    conn.events_ = 0;
    conn.version_ = 1;
    conn.failure_count_ = 0;
    conn.status_ = Status::Dead;
    conn.outbound_ = false;
    conn.next_request_ = PEER_REQUEST_GENERATION;
    conn.requests_ = {};

    conn.sending_id_ = -1;
    // An admission already handed to FS keeps the slot reserved until its reply.
    conn.rpkt_.wipe();
}

bool conn::enable_epollout(Connection& conn, Actor* a) {
    EpollEvent event{
        .events = conn.events_ |= EPOLLOUT, .fd = conn.fd_, .tag = conn.id_,
    };
    return ctl_epoll(a, &event, EPOLL_CTL_MOD) == -1;
}

bool conn::disable_epollout(Connection& conn, Actor* a) {
    EpollEvent event{
        .events = conn.events_ &= ~EPOLLOUT, .fd = conn.fd_, .tag = conn.id_,
    };
    return ctl_epoll(a, &event, EPOLL_CTL_MOD) == -1;
}

Error conn::read_(Connection& conn, BufferStore* buffers) {
    Packet& packet = conn.rpkt_;
    while (true) {
        uint64_t* offset = &packet.prefix_cursor_;
        uint64_t target = Packet::PREFIX_LEN;
        uint8_t* bytes = packet.get_prefix_cursor();

        if (*offset == target) {
            packet.get_len(&target);
            bool handshake = conn.status_ == Status::CryptoSynAck || conn.status_ == Status::CryptoAck;
            if (!target || target > Packet::MAX_LEN || (handshake && target != KEY_SIZE)) {
                return {-1, conn.id_, E_MALFORMED, conn.keys_.remote_auth_, "Invalid peer packet size"};
            }

            if (!packet.buff_) {
                packet.buff_ = grab_buff(buffers, target);
                if (!packet.buff_) {
                    return {-1, conn.id_, E_INTERNAL, conn.keys_.remote_auth_, "No peer packet buffer"};
                }
            }

            offset = &packet.body_cursor_;
            if (*offset == target) {
                // The first inbound handshake packet selects the key used by syn_ack().
                if (conn.status_ == Status::CryptoSynAck) {
                    packet.buff_->len = target;
                    return ESUCCESS;
                }

                if (packet.decrypt_body(conn.keys_.rx_) != 0) {
                    return {-1, conn.id_, E_MALFORMED, conn.keys_.remote_auth_, "Peer packet authentication failed"};
                }
                return ESUCCESS;
            }
            bytes = packet.get_body_cursor();
        }

        ssize_t count = read(conn.fd_, bytes, target - *offset);
        if (count > 0) {
            *offset += count;
        } else if (count < 0 && errno == EINTR) {
            continue;
        } else if (count < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            return ESUCCESS;
        } else {
            return {-1, conn.id_, E_INTERNAL, conn.keys_.remote_auth_, "Peer socket closed or read failed"};
        }
    }
}

Error conn::write_packet(Connection& conn, bool& complete) {
    Packet& packet = conn.wpkt_;
    uint64_t size;
    packet.get_len(&size);
    complete = false;

    while (packet.prefix_cursor_ < Packet::PREFIX_LEN || packet.body_cursor_ < size) {
        bool prefix = packet.prefix_cursor_ < Packet::PREFIX_LEN;
        auto& offset = prefix ? packet.prefix_cursor_ : packet.body_cursor_;
        uint64_t end = prefix ? Packet::PREFIX_LEN : size;
        const uint8_t* bytes = prefix ? packet.get_prefix_cursor() : packet.get_body_cursor();

        ssize_t written = send(conn.fd_, bytes, end - offset, MSG_NOSIGNAL);
        if (written > 0) {
            offset += written;
        } else if (written < 0 && errno == EINTR) {
            continue;
        } else if (written < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            return ESUCCESS;
        } else {
            return {-1, conn.id_, E_INTERNAL, conn.keys_.remote_auth_, "Peer socket write failed"};
        }
    }

    complete = true;
    return ESUCCESS;
}

Error conn::write_(Connection& conn, P2P& man, int& completed_id) {
    Packet& packet = conn.wpkt_;
    completed_id = -1;

    while (true) {
        if (!packet.buff_) {
            if (conn.status_ != Status::Live ||
                (conn.direct_packets_.empty() && conn.pending_ids_.empty())) {
                disable_epollout(conn, man.chans_);
                return ESUCCESS;
            }

            bool direct = !conn.direct_packets_.empty();
            int id = direct ? DIRECT_PACKET_ID : conn.pending_ids_.front();
            const Msg& msg = direct ? conn.direct_packets_.front().msg : man.messenger_.get_msg(id);
            if (!msg.data || !msg.data->len || msg.data->len > msg.data->cap ||
                msg.data->len > Packet::MAX_LEN) {
                return {-1, conn.id_, E_INTERNAL, conn.keys_.remote_auth_, "Invalid outgoing peer packet"};
            }

            packet.buff_ = grab_buff(man.buffers_, msg.data->len);
            if (!packet.buff_) {
                return {-1, conn.id_, E_INTERNAL, conn.keys_.remote_auth_, "No outgoing peer packet buffer"};
            }

            packet.set_code(msg.code);
            packet.set_too(msg.too);
            packet.set_request_id(direct ? conn.direct_packets_.front().request_id : 0);
            packet.set_key(man.keys_.pub);
            packet.set_version(conn.version_);
            packet.set_len(msg.data->len);
            memcpy(packet.buff_->b, msg.data->b, msg.data->len);

            // Encrypt once. A partial send must resume from the same ciphertext and nonce.
            if (packet.encrypt_body(conn.keys_.tx_) != 0) {
                return {-1, conn.id_, E_INTERNAL, conn.keys_.remote_auth_, "Peer packet encryption failed"};
            }
            conn.sending_id_ = id;
        }

        bool complete;
        Error error = write_packet(conn, complete);
        if (is_err(&error) || !complete) {
            return error;
        }

        put_buff(man.buffers_, packet.buff_);
        packet.buff_ = nullptr;
        packet.wipe();

        if (conn.sending_id_ != -1) {
            completed_id = conn.sending_id_;
            conn.sending_id_ = -1;
            if (completed_id != DIRECT_PACKET_ID) {
                conn.pending_ids_.pop_front();
            }
            return ESUCCESS;
        }
    }
}
