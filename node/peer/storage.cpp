/*
 * Copyright (c) 2026 Jolsho
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "networker.h"
#include "sz_node/fs.h"

namespace peer {

bool Networker::submit_storage(Connection& conn, RequestContext& request, int code,
                              const void* prefix, size_t prefix_size, const Vec& body) {
    if (!msg_has_room(outgoing_, PRIORITY_WORK)) {
        return false;
    }
    Vec* input = grab_buff(buffers_, prefix_size + body.len);
    if (!input) {
        return false;
    }
    vec_write(input, prefix, prefix_size);
    vec_write(input, body.b, body.len);

    // FS echoes a local connection and slot index. Closing the socket reserves that slot.
    auto id = (&conn - connections_.data() - 1) * REQUEST_SLOTS +
              (&request - conn.requests.data()) + 1;
    *consume_msg(outgoing_) = Msg{
        .too = ACTOR_FS, .from = ACTOR_P2P, .reliable = true,
        .id = static_cast<ConnID>(id), .code = code, .priority = PRIORITY_WORK, .data = input,
    };
    request.waiting_for_storage = true;
    return true;
}

void Networker::receive_storage(Msg& msg) {
    if (msg.is_wiped) {
        put_buff(buffers_, msg.data);
        msg.data = nullptr;
        return;
    }
    if (msg.from != ACTOR_FS ||
        (msg.code != FS_VOUCHER_OFFER_REPLY && msg.code != FS_VOUCHER_OFFER_FAILED)) {
        msg_discard(&msg);
        return;
    }

    if (msg.id && msg.id <= CONNECTION_CAP * REQUEST_SLOTS) {
        size_t index = msg.id - 1;
        Connection& conn = connections_[1 + index / REQUEST_SLOTS];
        RequestContext& request = conn.requests[index % REQUEST_SLOTS];
        if (request.waiting_for_storage) {
            const auto& handler = handlers[static_cast<size_t>(request.handler)];
            bool sent = conn.fd >= 0 && handler.storage_reply(*this, conn, request, msg);
            finish_request(request, sent ? RequestResult::Complete : RequestResult::Disconnected);
            if (!sent && conn.fd >= 0) {
                close_connection(conn);
            }
        }
    }

    if (msg.data) {
        msg_wipe(&msg);
        msg.too = ACTOR_FS;
        msg.priority = PRIORITY_CONT;
        *consume_msg(outgoing_) = msg;
        msg.data = nullptr;
    }
}

}
