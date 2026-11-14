/*
 * Copyright (c) 2026 Jolsho
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include <cerrno>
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
    conn.failure_count_ = 0;
    conn.status_ = Status::Dead;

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
            if (!target || target > Packet::MAX_LEN) {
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

int conn::write_(Connection& conn, P2P& man) {
    if (!conn.wpkt_.buff_ && conn.pending_ids_.size() > 0) {
        int mid = conn.pending_ids_.front();
        const Msg& m = man.messenger_.get_msg(mid);

        conn.wpkt_.set_code(m.code);
        conn.wpkt_.set_too(m.too);

        conn.wpkt_.set_key(man.keys_.pub);
        conn.wpkt_.set_version(conn.version_);

        if (m.data->len > 0) {
            conn.wpkt_.set_len(m.data->len);
            conn.wpkt_.buff_ = grab_buff(man.buffers_, m.data->len);
            memcpy(conn.wpkt_.buff_->b, m.data->b, m.data->len);
        }
    }

    uint8_t* cursor;
    uint64_t total;
    uint64_t* offset;

    if (conn.wpkt_.prefix_cursor_ < Packet::PREFIX_LEN) {
        total = Packet::PREFIX_LEN;
        offset = &conn.wpkt_.prefix_cursor_;
        cursor = conn.wpkt_.get_prefix_cursor();
    } else {
        conn.wpkt_.get_len(&total);
        offset = &conn.wpkt_.body_cursor_;
        cursor = conn.wpkt_.get_body_cursor();
    }

    uint64_t written = write(conn.fd_, cursor, total - *offset);
    if (written < 0 && (errno = EAGAIN || errno == EWOULDBLOCK)) {
        return -1;
    } else if (written < 0) {
        conn.failure_count_++;
    }
    *offset += written;

    if (*offset == total) {
        put_buff(man.buffers_, conn.wpkt_.buff_);
        conn.wpkt_.buff_ = NULL;
        int mid = conn.pending_ids_.front();
        conn.pending_ids_.erase(conn.pending_ids_.begin());

        conn.wpkt_.wipe();

        if (conn.pending_ids_.size() == 0) 
            disable_epollout(conn, man.chans_);

        return mid;
    }

    return -1;
}
