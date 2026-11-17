/*
 * Copyright (c) 2026 Jolsho
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "vouchers.h"
#include "networker.h"
#include "storage.h"
#include "sz_common/hash.h"
#include "sz_node/fs.h"
#include <new>

namespace peer {

PeerRequestID offer_voucher(Networker& net, ConnID id, const VoucherSubmission& offer,
                            VoucherOffer& context, Clock::time_point deadline) {
    uint8_t bytes[VOUCHER_SUBMISSION_SIZE];
    if (marshal_voucher_submission(bytes, &offer) != sizeof(bytes)) {
        return 0;
    }
    Hasher hasher = new_hasher();
    hash_update(&hasher, bytes, sizeof(bytes));
    return start_voucher_offer(net, id, bytes, hash_finalize(&hasher), context, deadline);
}

PeerRequestID start_voucher_offer(Networker& net, ConnID id, const uint8_t* packet,
                                  const HashT& hash, VoucherOffer& context,
                                  Clock::time_point deadline) {
    auto request = start_request(net, id, HandlerID::SendVoucher, &context, deadline,
                                 PEER_VOUCHER_OFFER, packet, VOUCHER_SUBMISSION_SIZE);
    if (request) {
        context = {.hash = hash};
    }
    return request;
}

static FrameResult receive_voucher_reply(
    Networker&, Connection&, RequestContext& request, PktCode code, const Vec& body
) {
    auto& offer = *static_cast<VoucherOffer*>(request.context);
    HashT hash;
    VoucherOfferStatus status;
    if (code != PEER_VOUCHER_OFFER_REPLY ||
        parse_voucher_offer_reply(&status, &hash, body.b, body.len) != 0 ||
        !hash_is_equal(&hash, &offer.hash)) {
        return FrameResult::Invalid;
    }

    offer.status = status;
    return FrameResult::Done;
}

static bool queue_voucher_reply(Networker& net, Connection& conn, PeerRequestID id,
                                VoucherOfferStatus status, const HashT& hash) {
    uint8_t bytes[VOUCHER_OFFER_REPLY_SIZE];
    marshal_voucher_offer_reply(bytes, status, &hash);
    return queue_frame(net, conn, PEER_VOUCHER_OFFER_REPLY, id, bytes, sizeof(bytes));
}

static FrameResult receive_voucher(
    Networker& net, Connection& conn, RequestContext& request, PktCode code, const Vec& body
) {
    if (code != PEER_VOUCHER_OFFER || body.len != VOUCHER_SUBMISSION_SIZE) {
        return FrameResult::Invalid;
    }
    if (request.waiting_for_storage) {
        return FrameResult::Pending;
    }

    Hasher hasher = new_hasher();
    hash_update(&hasher, body.b, body.len);
    HashT hash = hash_finalize(&hasher);

    VoucherOfferStatus status = VOUCHER_OFFER_DENIED;
    VoucherSubmission offer;
    if (parse_voucher_submission(&offer, body.b, body.len) > 0) {
        const Key* peer = account_peer(net, offer.voucher.sender);
        if (!peer) {
            status = VOUCHER_OFFER_RETRY;
        } else if (memcmp(peer->b, conn.remote.b, KEY_SIZE) == 0) {
            status = VOUCHER_OFFER_RETRY;
            auto* pending = new (std::nothrow) HashT(hash);
            if (pending && submit_storage(net, conn, request, FS_VOUCHER_OFFER,
                                          conn.remote.b, KEY_SIZE, body)) {
                request.context = pending;
                return FrameResult::Pending;
            }
            delete pending;
        }
    }

    return queue_voucher_reply(net, conn, request.id, status, hash)
        ? FrameResult::Done : FrameResult::Invalid;
}

static bool finish_voucher_admission(Networker& net, Connection& conn, RequestContext& request,
                                     const Msg& msg) {
    const auto& hash = *static_cast<HashT*>(request.context);
    if (msg.code == FS_VOUCHER_OFFER_FAILED || !msg.data) {
        return queue_voucher_reply(net, conn, request.id, VOUCHER_OFFER_RETRY, hash);
    }

    return queue_frame(net, conn, PEER_VOUCHER_OFFER_REPLY, request.id, msg.data->b, msg.data->len);
}

const Handler send_voucher_handler{
    receive_voucher_reply,
    [](void* context, RequestResult result) { static_cast<VoucherOffer*>(context)->result = result; },
};

const Handler receive_voucher_handler{
    receive_voucher,
    [](void* context, RequestResult) { delete static_cast<HashT*>(context); },
    finish_voucher_admission,
};

}
