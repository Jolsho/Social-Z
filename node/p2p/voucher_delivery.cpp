/*
 * Copyright (c) 2026 Jolsho
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "manager.h"
#include "sz_common/hash.h"
#include "sz_node/fs.h"

Error P2P::handle_voucher_packet(Connection& conn, PktCode code) {
    const Vec& packet = *conn.rpkt_.buff_;
    PeerRequestID request_id = conn.rpkt_.request_id();
    if (code == PEER_VOUCHER_OFFER_REPLY) {
        auto& request = conn.requests_[peer_request_index(request_id)];
        if (!request.offer || request.id != request_id) {
            return ESUCCESS;
        }

        VoucherOfferStatus status;
        HashT hash;
        if (parse_voucher_offer_reply(&status, &hash, packet.b, packet.len) != 0) {
            return {-1, conn.id_, E_MALFORMED, conn.keys_.remote_auth_, "Invalid voucher offer reply"};
        }

        if (hash_is_equal(&request.offer->entry.id.packet_hash, &hash)) {
            request.offer->phase =
                status == VOUCHER_OFFER_RETRY ? OutboxPhase::Retry : OutboxPhase::Remove;
            request = {};
        }
        return ESUCCESS;
    }

    if (request_id < PEER_REQUEST_GENERATION || (request_id & 1u) == conn.outbound_) {
        return {-1, conn.id_, E_MALFORMED, conn.keys_.remote_auth_, "Invalid voucher request ID"};
    }
    if (packet.len != VOUCHER_SUBMISSION_SIZE) {
        return {-1, conn.id_, E_MALFORMED, conn.keys_.remote_auth_, "Invalid voucher offer size"};
    }

    VoucherOfferStatus status = VOUCHER_OFFER_DENIED;
    VoucherSubmission offer;
    if (parse_voucher_submission(&offer, packet.b, packet.len) > 0) {
        auto forwarding = account_peers_.find(offer.voucher.sender);
        if (forwarding == account_peers_.end()) {
            status = VOUCHER_OFFER_RETRY;
        } else if (forwarding->second == conn.keys_.remote_auth_) {
            status = VOUCHER_OFFER_RETRY;
            if (!conn.admitting_offer_ && msg_has_room(free_out_msgs_, PRIORITY_WORK)) {
                Vec* body = grab_buff(buffers_, FS_VOUCHER_OFFER_SIZE);
                if (body) {
                    // Storage receives the authenticated forwarding peer alongside the signed offer.
                    vec_write(body, conn.keys_.remote_auth_.b, KEY_SIZE);
                    vec_write(body, packet.b, packet.len);
                    *consume_msg(free_out_msgs_) = Msg{
                        .too = ACTOR_FS, .from = ACTOR_P2P, .reliable = true,
                        .id = conn.id_, .code = FS_VOUCHER_OFFER, .priority = PRIORITY_WORK,
                        .data = body,
                    };
                    conn.admitting_offer_ = request_id;
                    return ESUCCESS;
                }
            }
        }
    }

    // Unavailable forwarding information or storage capacity can be retried.
    Hasher hasher = new_hasher();
    hash_update(&hasher, packet.b, packet.len);
    HashT hash = hash_finalize(&hasher);
    Vec* reply = grab_buff(buffers_, VOUCHER_OFFER_REPLY_SIZE);
    if (reply) {
        vec_grow_by(reply, marshal_voucher_offer_reply(reply->b, status, &hash));
        Msg msg{.too = ACTOR_P2P, .from = ACTOR_P2P,
                .code = PEER_VOUCHER_OFFER_REPLY, .data = reply};
        if (queue_peer_packet(conn.id_, msg, request_id)) {
            return ESUCCESS;
        }
        put_buff(buffers_, reply);
    }
    return {-1, conn.id_, E_INTERNAL, conn.keys_.remote_auth_, "Could not queue voucher offer reply"};
}

void P2P::return_voucher_admission(Msg& msg) {
    if (msg.id && msg.id < connections_.size()) {
        Connection& conn = connections_[msg.id];
        PeerRequestID request_id = conn.admitting_offer_;
        conn.admitting_offer_ = 0;
        if (request_id && conn.status_ == conn::Status::Live &&
            msg.code == FS_VOUCHER_OFFER_REPLY) {
            Msg reply = msg;
            reply.too = ACTOR_P2P;
            reply.code = PEER_VOUCHER_OFFER_REPLY;
            if (queue_peer_packet(conn.id_, reply, request_id)) {
                msg.data = nullptr;
                return;
            }
        }
    }

    if (msg.data) {
        return_peer_packet(msg, P2P_SEND_FAILED);
        msg.data = nullptr;
    }
}
