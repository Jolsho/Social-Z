/*
 * Copyright (c) 2026 Jolsho
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "networker.h"
#include "sockets.h"
#include "storage.h"
#include <algorithm>
#include <sodium.h>
#include <sys/epoll.h>
#include <unistd.h>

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
    if (listener_ >= 0) {
        close(listener_);
    }
    for (Connection& conn : connections_) {
        if (conn.fd >= 0) {
            close_connection(*this, conn);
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

bool poll_once(Networker& net, int wait_ms) {
    if (!net.events_ || !net.incoming_ || !net.outgoing_) {
        return false;
    }
    if (wait_ms < 0 || wait_ms > 1000) {
        wait_ms = 1000; // Service handshake deadlines and outbox scans on idle sockets.
    }
    poll_actor(&net.actor_, net.events_, net.incoming_, net.outgoing_, wait_ms);
    if (net.events_->size < 0) {
        return false;
    }

    while (Msg* msg = consume_msg(net.incoming_)) {
        if (!msg->is_wiped && msg->data && !msg_has_room(net.outgoing_, PRIORITY_CONT)) {
            unconsume_msg(net.incoming_);
            break;
        }
        receive_storage(net, *msg);
    }

    const auto now = Clock::now();
    for (Connection& conn : net.connections_) {
        if (conn.fd < 0) {
            continue;
        }
        if (!conn.ready && conn.handshake_deadline <= now) {
            close_connection(net, conn);
            continue;
        }
        for (RequestContext& request : conn.requests) {
            if (request.handler == HandlerID::None || request.deadline == Clock::time_point{} ||
                request.deadline > now) {
                continue;
            }
            if (request_handler(request.handler).poll) {
                // Interrupting a partially written frame requires closing the socket.
                close_connection(net, conn);
                break;
            }
            if (!request.waiting_for_storage) {
                finish_request(request, RequestResult::TimedOut);
            }
        }
    }

    // Level-triggered readiness lets each socket advance one frame per direction per pass.
    for (int i = 0; i < net.events_->size; ++i) {
        const auto& event = net.events_->events[i];
        if (event.fd == net.listener_) {
            accept_peer(net);
            continue;
        }
        if (!event.tag || event.tag >= net.connections_.size()) {
            continue;
        }
        Connection& conn = net.connections_[event.tag];
        if (conn.fd != event.fd) {
            continue;
        }
        uint32_t flags = event.events;
        if ((flags & EPOLLERR) || ((flags & EPOLLIN) && !conn.read_paused && !read_frame(net, conn)) ||
            ((flags & EPOLLOUT) && !write_frame(net, conn)) ||
            ((flags & EPOLLHUP) && (!(flags & EPOLLIN) || conn.read_paused))) {
            close_connection(net, conn);
        }
    }

    for (Connection& conn : net.connections_) {
        for (RequestContext& request : conn.requests) {
            if (request.handler != HandlerID::None) {
                if (auto poll = request_handler(request.handler).poll) {
                    poll(net, conn, request);
                }
            }
        }
    }

    if (net.outbox_.offers_per_turn) {
        poll_outbox(net, now);
    }
    if (net.redemptions_.limit) {
        poll_redemptions(net, now);
    }
    if (net.incoming_->cursor_ || net.outgoing_->cursor_) {
        update_actor(&net.actor_, &net.incoming_->cursor_, &net.outgoing_->cursor_);
    }
    return true;
}

void bind_account(Networker& net, const Key& account, const Key& peer) {
    auto route = std::find_if(net.account_peers_.begin(), net.account_peers_.end(),
        [&](const AccountPeer& row) { return memcmp(row.account.b, account.b, KEY_SIZE) == 0; });
    if (route == net.account_peers_.end()) {
        net.account_peers_.push_back({account, peer});
    } else {
        route->peer = peer;
    }
}

const Key* account_peer(const Networker& net, const Key& account) {
    auto route = std::find_if(net.account_peers_.begin(), net.account_peers_.end(),
        [&](const AccountPeer& row) { return memcmp(row.account.b, account.b, KEY_SIZE) == 0; });
    return route == net.account_peers_.end() ? nullptr : &route->peer;
}

}
