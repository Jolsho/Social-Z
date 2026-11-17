/*
 * Copyright (c) 2026 Jolsho
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "storage.h"
#include "networker.h"
#include "sz_node/fs.h"

namespace peer {

bool queue_storage(Networker& net, ConnID id, int code, const void* prefix, size_t prefix_size,
                   const Vec* body) {
    if (!msg_has_room(net.outgoing_, PRIORITY_WORK)) {
        return false;
    }
    Vec* input = grab_buff(net.buffers_, prefix_size + (body ? body->len : 0));
    if (!input) {
        return false;
    }
    vec_write(input, prefix, prefix_size);
    if (body) {
        vec_write(input, body->b, body->len);
    }

    *consume_msg(net.outgoing_) = Msg{
        .too = ACTOR_FS, .from = ACTOR_P2P, .reliable = true,
        .id = id, .code = code, .priority = PRIORITY_WORK, .data = input,
    };
    return true;
}

bool submit_storage(Networker& net, Connection& conn, RequestContext& request, int code,
                    const void* prefix, size_t prefix_size, const Vec& body) {
    // FS echoes a local connection and slot index. Closing the socket reserves that slot.
    auto id = (&conn - net.connections_.data() - 1) * REQUEST_SLOTS +
              (&request - conn.requests.data()) + 1;
    if (!queue_storage(net, static_cast<ConnID>(id), code, prefix, prefix_size, &body)) {
        return false;
    }
    request.waiting_for_storage = true;
    return true;
}

void receive_storage(Networker& net, Msg& msg) {
    if (msg.is_wiped) {
        put_buff(net.buffers_, msg.data);
        msg.data = nullptr;
        return;
    }
    if (msg.from != ACTOR_FS) {
        msg_discard(&msg);
        return;
    }

    if (msg.code == FS_OUTBOX_REPLY || msg.code == FS_OUTBOX_FAILED) {
        receive_outbox(net, msg);
    } else if ((msg.code == FS_VOUCHER_OFFER_REPLY || msg.code == FS_VOUCHER_OFFER_FAILED) &&
               msg.id && msg.id < OUTBOX_PULL_ID) {
        size_t index = msg.id - 1;
        Connection& conn = net.connections_[1 + index / REQUEST_SLOTS];
        RequestContext& request = conn.requests[index % REQUEST_SLOTS];
        if (request.waiting_for_storage) {
            const auto& handler = request_handler(request.handler);
            bool sent = conn.fd >= 0 && handler.storage_reply(net, conn, request, msg);
            finish_request(request, sent ? RequestResult::Complete : RequestResult::Disconnected);
            if (!sent && conn.fd >= 0) {
                close_connection(net, conn);
            }
        }
    }

    if (msg.data) {
        msg_wipe(&msg);
        msg.too = ACTOR_FS;
        msg.priority = PRIORITY_CONT;
        *consume_msg(net.outgoing_) = msg;
        msg.data = nullptr;
    }
}

}
