/*
 * Copyright (c) 2026 Jolsho
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "networker.h"
#include "sz_common/paths.h"

namespace peer {

const Networker::Handler Networker::handlers[] = {
    {},
    {receive_ping, [](void* context, RequestResult result) {
        if (context) {
            static_cast<Ping*>(context)->result = result;
        }
    }},
};

void Networker::finish_request(RequestContext& request, RequestResult result) {
    handlers[static_cast<size_t>(request.handler)].cleanup(request.context, result);
    request.handler = HandlerID::None;
    request.context = nullptr;
    // Keep the last ID so an old opening frame cannot recreate a finished request.
}

PeerRequestID Networker::ping(ConnID id, Ping& context, Clock::time_point deadline) {
    if (!ready(id)) {
        return 0;
    }

    Connection& conn = connections_[id];
    // The connector uses odd slots and the acceptor uses even slots on the wire.
    for (size_t index = conn.initiator; index < REQUEST_SLOTS; index += 2) {
        RequestContext& request = conn.requests[index];
        if (request.handler != HandlerID::None) {
            continue;
        }

        PeerRequestID wire_id = conn.next_generation + index;
        if (!conn.next_generation ||
            !queue_frame(conn, P2P_PING, wire_id, &context.value, sizeof(context.value))) {
            return 0;
        }

        conn.next_generation += REQUEST_SLOTS;
        context.result = RequestResult::Pending;
        request = {wire_id, HandlerID::Ping, &context, deadline};
        return wire_id;
    }
    return 0;
}

bool Networker::dispatch_frame(Connection& conn) {
    PeerRequestID id = conn.reader.request_id();
    if (id < REQUEST_SLOTS) {
        return false;
    }

    PktCode code;
    conn.reader.get_code(&code);
    RequestContext& request = conn.requests[id % REQUEST_SLOTS];
    bool local = (id & 1u) == conn.initiator;
    if (request.handler == HandlerID::None || request.id != id) {
        if (local || id <= request.id) {
            return true; // A reply or continuation for a request that has already ended.
        }
        if (request.handler != HandlerID::None || code != P2P_PING) {
            return false;
        }
        request = {.id = id, .handler = HandlerID::Ping};
    }

    // Only an opening frame selects a handler. Continuations use the slot's handler.
    const auto& handler = handlers[static_cast<size_t>(request.handler)];
    FrameResult result = handler.receive(*this, conn, request, code, *conn.reader.buff_);
    if (result == FrameResult::Done) {
        finish_request(request, RequestResult::Complete);
    }
    return result != FrameResult::Invalid;
}

Networker::FrameResult Networker::receive_ping(
    Networker& net, Connection& conn, RequestContext& request, PktCode code, const Vec& body
) {
    if (body.len != 1) {
        return FrameResult::Invalid;
    }
    if (request.context) {
        const auto& ping = *static_cast<Ping*>(request.context);
        return code == P2P_PONG && body.b[0] == ping.value ? FrameResult::Done : FrameResult::Invalid;
    }

    if (code != P2P_PING || !net.queue_frame(conn, P2P_PONG, request.id, body.b, body.len)) {
        return FrameResult::Invalid;
    }
    return FrameResult::Done;
}

}
