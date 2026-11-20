/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "inbox_delivery.h"
#include "networker.h"
#include "storage.h"
#include "sz_node/fs.h"

namespace peer {

PeerRequestID send_inbox_delivery(Networker& net, ConnID id, const InboxRecord& record,
                                  InboxDelivery& delivery, Clock::time_point deadline) {
    uint8_t bytes[INBOX_RECORD_MAX_SIZE];
    size_t size = marshal_inbox_record(bytes, &record);
    return start_inbox_delivery(net, id, bytes, size, delivery, deadline);
}

PeerRequestID start_inbox_delivery(Networker& net, ConnID id, const uint8_t* bytes, size_t size,
                                   InboxDelivery& delivery, Clock::time_point deadline) {
    if (size != INBOX_INVITATION_SIZE && size != INBOX_REPLY_SIZE) {
        return 0;
    }

    PeerRequestID request = start_request(net, id, HandlerID::SendInboxDelivery, &delivery,
                                           deadline, PEER_INBOX_DELIVERY, bytes, size);
    if (request) {
        delivery = {};
    }
    return request;
}

static FrameResult receive_delivery_reply(
    Networker&, Connection&, RequestContext& request, PktCode code, const Vec& body
) {
    if (code != PEER_INBOX_DELIVERY_REPLY || body.len != 1 || body.b[0] > INBOX_DELIVERY_RETRY) {
        return FrameResult::Invalid;
    }

    auto& delivery = *static_cast<InboxDelivery*>(request.context);
    delivery.status = static_cast<InboxDeliveryStatus>(body.b[0]);
    return FrameResult::Done;
}

static FrameResult receive_delivery(
    Networker& net, Connection& conn, RequestContext& request, PktCode code, const Vec& body
) {
    if (code != PEER_INBOX_DELIVERY || (body.len != INBOX_INVITATION_SIZE && body.len != INBOX_REPLY_SIZE)) {
        return FrameResult::Invalid;
    }
    if (request.waiting_for_storage ||
        submit_storage(net, conn, request, FS_INBOX_DELIVERY, nullptr, 0, &body)) {
        return FrameResult::Pending;
    }

    const uint8_t status = INBOX_DELIVERY_RETRY;
    return queue_frame(net, conn, PEER_INBOX_DELIVERY_REPLY, request.id, &status, sizeof(status))
        ? FrameResult::Done : FrameResult::Invalid;
}

static void finish_delivery(Networker& net, Connection& conn, RequestContext& request, Msg& msg) {
    uint8_t status = INBOX_DELIVERY_RETRY;
    if (msg.code == FS_INBOX_DELIVERY_REPLY && msg.data && msg.data->len == 1) {
        status = msg.data->b[0];
    }
    bool sent = conn.fd >= 0 &&
        queue_frame(net, conn, PEER_INBOX_DELIVERY_REPLY, request.id, &status, sizeof(status));
    finish_request(request, sent ? RequestResult::Complete : RequestResult::Disconnected);
    if (!sent && conn.fd >= 0) {
        close_connection(net, conn);
    }
}

const Handler send_inbox_delivery_handler{
    receive_delivery_reply,
    [](void* context, RequestResult result) { static_cast<InboxDelivery*>(context)->result = result; },
};

const Handler receive_inbox_delivery_handler{
    receive_delivery,
    [](void*, RequestResult) {},
    finish_delivery,
};

}
