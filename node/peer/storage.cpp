/*
 * Copyright (c) 2026 Jolsho
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "storage.h"
#include "networker.h"
#include "sz_node/fs.h"

namespace peer {

static void send_storage(Networker& net, ConnID id, int code, Vec* data) {
    *consume_msg(net.outgoing_) = Msg{
        .too = ACTOR_FS, .from = ACTOR_P2P, .reliable = true,
        .id = id, .code = code, .priority = PRIORITY_WORK, .data = data,
    };
}

bool queue_storage(Networker& net, ConnID id, int code, const void* prefix, size_t prefix_size,
                   const Vec* body) {
    if (!msg_has_room(net.outgoing_, PRIORITY_WORK)) {
        return false;
    }
    Vec* input = grab_buff(net.buffers_, prefix_size + (body ? body->len : 0));
    if (!input) {
        return false;
    }
    if (prefix_size) {
        vec_write(input, prefix, prefix_size);
    }
    if (body) {
        vec_write(input, body->b, body->len);
    }

    send_storage(net, id, code, input);
    return true;
}

static ConnID storage_id(const Networker& net, const Connection& conn, const RequestContext& request) {
    // FS echoes the local connection and slot index until the request settles.
    auto id = (&conn - net.connections_.data() - 1) * REQUEST_SLOTS +
              (&request - conn.requests.data()) + 1;
    return static_cast<ConnID>(id);
}

bool submit_storage(Networker& net, Connection& conn, RequestContext& request, int code,
                    const void* prefix, size_t prefix_size, const Vec* body) {
    if (!queue_storage(net, storage_id(net, conn, request), code, prefix, prefix_size, body)) {
        return false;
    }
    request.waiting_for_storage = true;
    return true;
}

bool submit_storage_buffer(Networker& net, Connection& conn, RequestContext& request,
                           int code, Vec*& buffer) {
    if (!msg_has_room(net.outgoing_, PRIORITY_WORK)) {
        return false;
    }
    send_storage(net, storage_id(net, conn, request), code, buffer);
    buffer = nullptr;
    request.waiting_for_storage = true;
    return true;
}

void receive_storage(Networker& net, Msg& msg) {
    if (!msg.is_wiped && msg.from != ACTOR_FS) {
        msg_discard(&msg);
        return;
    }

    // Successful DATA, final read returns, and aborts have no separate reply.
    bool storage_ack = msg.is_wiped && msg.from == ACTOR_P2P &&
        (msg.code == FS_BLOB_DATA || msg.code == FS_BLOB_NEXT || msg.code == FS_BLOB_ABORT);
    if (!msg.is_wiped && (msg.code == FS_OUTBOX_REPLY || msg.code == FS_OUTBOX_FAILED)) {
        receive_outbox(net, msg);
    } else if (!msg.is_wiped &&
               (msg.code == FS_REDEMPTION_PAGE || msg.code == FS_REDEMPTION_UPDATED ||
                msg.code == FS_REDEMPTION_FAILED)) {
        receive_redemptions(net, msg);
    } else if ((!msg.is_wiped || storage_ack) && msg.id && msg.id < OUTBOX_PULL_ID) {
        size_t index = msg.id - 1;
        Connection& conn = net.connections_[1 + index / REQUEST_SLOTS];
        RequestContext& request = conn.requests[index % REQUEST_SLOTS];
        bool deliver = request.waiting_for_storage;
        if (!msg.is_wiped && msg.code == FS_VOUCHER_REVOKED) {
            deliver = request.handler == HandlerID::RedeemVoucher;
        } else if (!msg.is_wiped && msg.code == FS_VOUCHER_SOURCE_DELETED) {
            deliver = request.handler == HandlerID::FulfillVoucher;
        }
        if (deliver) {
            const auto& handler = request_handler(request.handler);
            handler.storage_reply(net, conn, request, msg);
        }
    }

    if (msg.is_wiped) {
        put_buff(net.buffers_, msg.data);
        msg.data = nullptr;
    } else if (msg.data) {
        msg_wipe(&msg);
        msg.too = ACTOR_FS;
        msg.priority = PRIORITY_CONT;
        *consume_msg(net.outgoing_) = msg;
        msg.data = nullptr;
    }
}

}
