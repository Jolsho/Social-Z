/*
 * Copyright (c) 2026 Jolsho
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "networker.h"
#include "sz_common/hash.h"
#include "sz_node/fs.h"
#include <algorithm>
#include <new>

namespace peer {

void Networker::bind_account(const Key& account, const Key& peer) {
    auto route = std::find_if(account_peers_.begin(), account_peers_.end(),
        [&](const AccountPeer& row) { return memcmp(row.account.b, account.b, KEY_SIZE) == 0; });
    if (route == account_peers_.end()) {
        account_peers_.push_back({account, peer});
    } else {
        route->peer = peer;
    }
}

PeerRequestID Networker::offer_voucher(ConnID id, const VoucherSubmission& offer,
                                       VoucherOffer& context, Clock::time_point deadline) {
    uint8_t bytes[VOUCHER_SUBMISSION_SIZE];
    if (marshal_voucher_submission(bytes, &offer) != sizeof(bytes)) {
        return 0;
    }
    auto request = start_request(id, HandlerID::SendVoucher, &context, deadline,
                                 PEER_VOUCHER_OFFER, bytes, sizeof(bytes));
    if (request) {
        Hasher hasher = new_hasher();
        hash_update(&hasher, bytes, sizeof(bytes));
        context = {.hash = hash_finalize(&hasher)};
    }
    return request;
}

Networker::FrameResult Networker::receive_voucher_reply(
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

bool Networker::queue_voucher_reply(Connection& conn, PeerRequestID id,
                                   VoucherOfferStatus status, const HashT& hash) {
    uint8_t bytes[VOUCHER_OFFER_REPLY_SIZE];
    marshal_voucher_offer_reply(bytes, status, &hash);
    return queue_frame(conn, PEER_VOUCHER_OFFER_REPLY, id, bytes, sizeof(bytes));
}

Networker::FrameResult Networker::receive_voucher(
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
        auto route = std::find_if(net.account_peers_.begin(), net.account_peers_.end(),
            [&](const AccountPeer& row) {
                return memcmp(row.account.b, offer.voucher.sender.b, KEY_SIZE) == 0;
            });
        if (route == net.account_peers_.end()) {
            status = VOUCHER_OFFER_RETRY;
        } else if (memcmp(route->peer.b, conn.remote.b, KEY_SIZE) == 0) {
            status = VOUCHER_OFFER_RETRY;
            auto* pending = new (std::nothrow) HashT(hash);
            if (pending && net.submit_storage(conn, request, FS_VOUCHER_OFFER,
                                               conn.remote.b, KEY_SIZE, body)) {
                request.context = pending;
                return FrameResult::Pending;
            }
            delete pending;
        }
    }

    return net.queue_voucher_reply(conn, request.id, status, hash)
        ? FrameResult::Done : FrameResult::Invalid;
}

bool Networker::finish_voucher_admission(Networker& net, Connection& conn, RequestContext& request,
                                        const Msg& msg) {
    const auto& hash = *static_cast<HashT*>(request.context);
    if (msg.code == FS_VOUCHER_OFFER_FAILED || !msg.data) {
        return net.queue_voucher_reply(conn, request.id, VOUCHER_OFFER_RETRY, hash);
    }

    return net.queue_frame(conn, PEER_VOUCHER_OFFER_REPLY, request.id, msg.data->b, msg.data->len);
}

}
