/*
 * Copyright (c) 2026 Jolsho
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "networker.h"
#include <sodium.h>
#include <sys/epoll.h>

namespace peer {

Networker::Networker(Actor& actor, const KeyPair& identity)
    : actor_(actor), identity_(identity)
{
    if (sodium_init() >= 0) {
        buffers_ = new_buffer_store(nullptr);
        events_ = new_event_buffer(CONNECTION_CAP);
        incoming_ = new_msg_buffer(actor_.events_size);
        outgoing_ = new_msg_buffer(actor_.events_size);
    }
}

Networker::~Networker() {
    for (Connection& conn : connections_) {
        if (conn.fd >= 0) {
            close_connection(conn);
        }
        for (RequestContext& request : conn.requests) {
            if (request.handler != HandlerID::None) {
                finish_request(request, RequestResult::Disconnected);
            }
        }
    }
    delete_event_buffer(events_);
    delete_msg_buffer(incoming_);
    delete_msg_buffer(outgoing_);
    delete_buffer_store(buffers_);
    sodium_memzero(&identity_, sizeof(identity_));
}

bool Networker::ready(ConnID id) const {
    return id && id < connections_.size() && connections_[id].ready;
}

bool Networker::watch(Connection& conn, int op, bool writable) {
    EpollEvent event{
        .events = static_cast<uint32_t>(writable ? EPOLLIN | EPOLLOUT : EPOLLIN),
        .fd = conn.fd,
        .tag = static_cast<uint32_t>(&conn - connections_.data()),
    };
    return ctl_epoll(&actor_, &event, op) == 0;
}

bool Networker::poll_once(int wait_ms) {
    if (!events_ || !incoming_ || !outgoing_) {
        return false;
    }
    poll_actor(&actor_, events_, incoming_, outgoing_, wait_ms);
    if (events_->size < 0) {
        return false;
    }

    while (Msg* msg = consume_msg(incoming_)) {
        if (!msg->is_wiped && msg->data && !msg_has_room(outgoing_, PRIORITY_CONT)) {
            unconsume_msg(incoming_);
            break;
        }
        receive_storage(*msg);
    }

    const auto now = Clock::now();
    for (Connection& conn : connections_) {
        if (conn.fd < 0) {
            continue;
        }
        for (RequestContext& request : conn.requests) {
            if (request.handler != HandlerID::None && !request.waiting_for_storage &&
                request.deadline != Clock::time_point{} && request.deadline <= now) {
                finish_request(request, RequestResult::TimedOut);
            }
        }
    }

    // Level-triggered readiness lets each socket advance one frame per direction per pass.
    for (int i = 0; i < events_->size; ++i) {
        const auto& event = events_->events[i];
        if (!event.tag || event.tag >= connections_.size()) {
            continue;
        }
        Connection& conn = connections_[event.tag];
        if (conn.fd != event.fd) {
            continue;
        }
        uint32_t flags = event.events;
        if ((flags & EPOLLERR) || ((flags & EPOLLIN) && !read_frame(conn)) ||
            ((flags & EPOLLOUT) && !write_frame(conn)) ||
            ((flags & EPOLLHUP) && !(flags & EPOLLIN))) {
            close_connection(conn);
        }
    }

    if (incoming_->cursor_ || outgoing_->cursor_) {
        update_actor(&actor_, &incoming_->cursor_, &outgoing_->cursor_);
    }
    return true;
}

}
