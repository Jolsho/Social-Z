/*
 * Copyright (c) 2026 Jolsho
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "manager.h"
#include "sz_node/utils/shutdown.h"
#include <cerrno>
#include <sys/epoll.h>
#include <sys/socket.h>

bool P2P::poll_once(int timeout_ms) {
    poll_actor(chans_, events_, in_msgs_, free_out_msgs_, timeout_ms);
    if (events_->size < 0) {
        return false;
    }

    while (Msg* msg = consume_msg(in_msgs_)) {
        // An admission reply may need to return its buffer immediately.
        if (msg->from != ACTOR_P2P && msg->data && !msg_has_room(free_out_msgs_, PRIORITY_CONT)) {
            unconsume_msg(in_msgs_);
            break;
        }
        Error error = handle_msg(msg);
        if (is_err(&error)) {
            handle_error(error);
        }
    }

    const auto now = std::chrono::steady_clock::now();
    for (int i = 0; i < events_->size; ++i) {
        const EpollEvent& event = events_->events[i];
        if (event.fd == listen_fd_) {
            for (size_t attempt = 0; attempt < MAX_CONNECTIONS; ++attempt) {
                int fd = accept4(listen_fd_, nullptr, nullptr, SOCK_NONBLOCK | SOCK_CLOEXEC);
                if (fd >= 0) {
                    add_socket(fd, Key{}, true);
                } else if (errno != EINTR) {
                    break;
                }
            }
            continue;
        }

        auto id = event.tag;
        if (!id || id >= connections_.size()) {
            continue;
        }
        Connection& conn = connections_[id];
        if (conn.fd_ != event.fd || conn.status_ == conn::Status::Dead) {
            continue;
        }
        if (event.events & EPOLLERR) {
            remove_socket(id);
            continue;
        }

        Error error = ESUCCESS;
        if (event.events & EPOLLIN) {
            error = readable_conn(conn);
        }
        if (!is_err(&error) && (event.events & EPOLLOUT) && !(event.events & EPOLLHUP)) {
            error = writeable_conn(conn);
        }
        if (is_err(&error)) {
            handle_error(error);
            remove_socket(id);
        } else if (event.events & EPOLLHUP) {
            remove_socket(id);
        } else if (conn.status_ == conn::Status::Live) {
            conn.deadline_ = now + std::chrono::seconds(CONNECTION_TIMEOUT);
        }
    }

    // Deadlines belong to the live slot, so an old timeout cannot close a reused slot.
    for (auto& conn : connections_) {
        if (conn.status_ != conn::Status::Dead && conn.deadline_ <= now) {
            remove_socket(conn.id_);
        }
        if (conn.status_ == conn::Status::Dead) {
            while (!conn.direct_packets_.empty() && msg_has_room(free_out_msgs_, PRIORITY_CONT)) {
                return_peer_packet(conn.direct_packets_.front().msg, P2P_SEND_FAILED);
                conn.direct_packets_.pop_front();
            }
        }
    }

    if (conf_.deliver_vouchers) {
        poll_outbox(now);
    }
    flush(logr_, free_out_msgs_);
    update_actor(chans_, &in_msgs_->cursor_, &free_out_msgs_->cursor_);
    return true;
}

void P2P::poll_loop() {
    while (!should_shutdown()) {
        if (!poll_once(500)) {
            sz_shutdown();
            return;
        }
    }
}
