/*
 * Copyright (c) 2026 Jolsho
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "requests.h"
#include "networker.h"
#include "fulfill_voucher.h"
#include "inbox_delivery.h"
#include "redeem_voucher.h"
#include "vouchers.h"
#include "sz_common/paths.h"

namespace peer {

static FrameResult receive_ping(
    Networker& net, Connection& conn, RequestContext& request, PktCode code, const Vec& body
);

static const Handler ping_handler{
    receive_ping,
    [](void* context, RequestResult result) {
        if (context) {
            static_cast<Ping*>(context)->result = result;
        }
    },
};

const Handler& request_handler(HandlerID id) {
    static const Handler* const handlers[] = {
        nullptr, &ping_handler, &send_voucher_handler, &receive_voucher_handler,
        &fulfill_voucher_handler, &redeem_voucher_handler,
        &send_inbox_delivery_handler, &receive_inbox_delivery_handler,
    };
    return *handlers[static_cast<size_t>(id)];
}

void finish_request(RequestContext& request, RequestResult result) {
    request_handler(request.handler).cleanup(request.context, result);
    request.handler = HandlerID::None;
    request.context = nullptr;
    request.waiting_for_storage = false;
    // Keep the last ID so an old opening frame cannot recreate a finished request.
}

PeerRequestID ping(Networker& net, ConnID id, Ping& context, Clock::time_point deadline) {
    auto request = start_request(net, id, HandlerID::Ping, &context, deadline,
                                 P2P_PING, &context.value, sizeof(context.value));
    if (request) {
        context.result = RequestResult::Pending;
    }
    return request;
}

RequestContext* reserve_request(Connection& conn, HandlerID handler, void* context,
                                Clock::time_point deadline) {
    // The connector uses odd slots and the acceptor uses even slots on the wire.
    for (size_t index = conn.initiator; index < REQUEST_SLOTS; index += 2) {
        RequestContext& request = conn.requests[index];
        if (request.handler != HandlerID::None) {
            continue;
        }

        if (!conn.next_generation) {
            return nullptr;
        }
        request = {static_cast<PeerRequestID>(conn.next_generation + index), handler, context, deadline};
        conn.next_generation += REQUEST_SLOTS;
        return &request;
    }
    return nullptr;
}

PeerRequestID start_request(Networker& net, ConnID id, HandlerID handler, void* context,
                            Clock::time_point deadline, PktCode code,
                            const void* body, size_t size) {
    if (!ready(net, id)) {
        return 0;
    }
    auto& conn = net.connections_[id];
    auto* request = reserve_request(conn, handler, context, deadline);
    if (!request) {
        return 0;
    }
    if (!queue_frame(net, conn, code, request->id, body, size)) {
        *request = {};
        return 0;
    }
    return request->id;
}

bool dispatch_frame(Networker& net, Connection& conn) {
    PeerRequestID id = conn.reader.request_id();
    if (id < REQUEST_SLOTS) {
        return false;
    }

    PktCode code;
    conn.reader.get_code(&code);
    RequestContext& request = conn.requests[id % REQUEST_SLOTS];
    bool local = (id & 1u) == conn.initiator;
    if (!local && request.handler == HandlerID::None && request.id == id &&
        code == PEER_VOUCHER_CANCEL) {
        // The source may have finished sending before the cancel arrived. Echo it anyway.
        request.handler = HandlerID::FulfillVoucher;
        request.deadline = voucher_transfer_deadline(UINT64_MAX);
    }
    if (request.handler == HandlerID::None || request.id != id) {
        if (local || id <= request.id) {
            return true; // A reply or continuation for a request that has already ended.
        }
        if (request.handler != HandlerID::None) {
            return false;
        }
        if (code == P2P_PING) {
            request = {.id = id, .handler = HandlerID::Ping};
        } else if (code == PEER_VOUCHER_OFFER) {
            request = {.id = id, .handler = HandlerID::ReceiveVoucher};
        } else if (code == PEER_VOUCHER_REDEEM) {
            request = {.id = id, .handler = HandlerID::FulfillVoucher};
        } else if (code == PEER_INBOX_DELIVERY) {
            request = {.id = id, .handler = HandlerID::ReceiveInboxDelivery};
        } else {
            return false;
        }
    }

    // Only an opening frame selects a handler. Continuations use the slot's handler.
    const auto& handler = request_handler(request.handler);
    FrameResult result = handler.receive(net, conn, request, code, *conn.reader.buff_);
    if (result == FrameResult::Done) {
        finish_request(request, RequestResult::Complete);
    }
    return result != FrameResult::Invalid;
}

static FrameResult receive_ping(
    Networker& net, Connection& conn, RequestContext& request, PktCode code, const Vec& body
) {
    if (body.len != 1) {
        return FrameResult::Invalid;
    }
    if (request.context) {
        const auto& ping = *static_cast<Ping*>(request.context);
        return code == P2P_PONG && body.b[0] == ping.value ? FrameResult::Done : FrameResult::Invalid;
    }

    if (code != P2P_PING || !queue_frame(net, conn, P2P_PONG, request.id, body.b, body.len)) {
        return FrameResult::Invalid;
    }
    return FrameResult::Done;
}

}
