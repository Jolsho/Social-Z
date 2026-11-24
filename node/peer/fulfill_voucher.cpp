/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "fulfill_voucher.h"
#include "networker.h"
#include "storage.h"
#include <new>

namespace peer {

static constexpr auto TRANSFER_TIMEOUT = std::chrono::seconds(60);

enum class FulfillmentStop { None, RecipientCanceled, SourceDeleted };

struct VoucherFulfillment {
    uint64_t expires_at;
    HashT digest;
    Vec* chunk = nullptr;
    bool final_chunk = false;
    bool queued = false;
    bool sent = false;
    FulfillmentStop stop = FulfillmentStop::None;
};

Clock::time_point voucher_transfer_deadline(uint64_t expires_at) {
    using namespace std::chrono;
    auto utc = system_clock::now().time_since_epoch();
    auto seconds_now = floor<seconds>(utc);
    if (expires_at <= static_cast<uint64_t>(seconds_now.count())) {
        return Clock::now();
    }
    auto left = expires_at - static_cast<uint64_t>(seconds_now.count());
    if (left > static_cast<uint64_t>(TRANSFER_TIMEOUT.count())) {
        return Clock::now() + TRANSFER_TIMEOUT;
    }
    return Clock::now() + seconds(left) - (utc - seconds_now);
}

static FrameResult receive_voucher_fulfillment(
    Networker& net, Connection& conn, RequestContext& request, PktCode code, const Vec& body) {
    if (code == PEER_VOUCHER_CANCEL && body.len == 1 &&
        body.b[0] == static_cast<uint8_t>(VoucherRedeemError::Denied)) {
        auto* transfer = static_cast<VoucherFulfillment*>(request.context);
        if (transfer && transfer->stop != FulfillmentStop::RecipientCanceled) {
            transfer->stop = FulfillmentStop::RecipientCanceled;
            request.deadline = Clock::now() + TRANSFER_TIMEOUT;
        }
        return FrameResult::Pending;
    }
    if (code != PEER_VOUCHER_REDEEM || body.len != VOUCHER_SIZE) {
        return FrameResult::Invalid;
    }
    if (request.context) {
        return FrameResult::Pending;
    }

    Voucher voucher;
    if (unmarshal_voucher(body.b, body.len, &voucher) != VOUCHER_SIZE) {
        return FrameResult::Invalid;
    }

    // FS verifies the signed voucher before opening the sender's package.
    auto* transfer = new (std::nothrow) VoucherFulfillment{voucher.expires_at, hash_voucher(&voucher)};
    if (transfer && submit_storage(net, conn, request, FS_VOUCHER_REDEEM, nullptr, 0, &body)) {
        request.context = transfer;
        request.deadline = Clock::now() + TRANSFER_TIMEOUT;
        return FrameResult::Pending;
    }
    delete transfer;

    auto error = VoucherRedeemError::Retry;
    return queue_frame(net, conn, PEER_VOUCHER_REDEEM_FAILED, request.id, &error, sizeof(error))
        ? FrameResult::Done : FrameResult::Invalid;
}

static void handle_package_read_reply(
    Networker& net, Connection& conn, RequestContext& request, Msg& msg) {
    auto* context = static_cast<VoucherFulfillment*>(request.context);
    if (msg.code == FS_VOUCHER_SOURCE_DELETED) {
        if (context && context->stop == FulfillmentStop::None && msg.data &&
            msg.data->len == HASH_SIZE && memcmp(msg.data->b, context->digest.b, HASH_SIZE) == 0) {
            context->stop = FulfillmentStop::SourceDeleted;
            request.deadline = Clock::now() + TRANSFER_TIMEOUT;
        }
        return; // Storage still returns any outstanding read or abort separately.
    }

    auto& transfer = *context;
    request.waiting_for_storage = false;
    if (msg.is_wiped) {
        if (transfer.stop == FulfillmentStop::None) {
            finish_request(request, conn.fd >= 0 ? RequestResult::Complete : RequestResult::Disconnected);
        }
        return;
    }

    if (msg.data && (msg.code == FS_BLOB_MORE || msg.code == FS_BLOB_REPLY)) {
        transfer.chunk = msg.data;
        msg.data = nullptr;
        transfer.final_chunk = msg.code == FS_BLOB_REPLY;
        if (transfer.stop == FulfillmentStop::None) {
            request.deadline = voucher_transfer_deadline(transfer.expires_at);
        }
        return;
    }
    if (transfer.stop != FulfillmentStop::None) {
        return;
    }

    auto error = VoucherRedeemError::Retry;
    switch (msg.code) {
        case FS_VOUCHER_REDEEM_BUSY: error = VoucherRedeemError::Busy; break;
        case FS_VOUCHER_REDEEM_MISSING: error = VoucherRedeemError::Missing; break;
        case FS_BLOB_DENIED: error = VoucherRedeemError::Denied; break;
    }
    bool sent = conn.fd >= 0 &&
        queue_frame(net, conn, PEER_VOUCHER_REDEEM_FAILED, request.id, &error, sizeof(error));
    finish_request(request, sent ? RequestResult::Complete : RequestResult::Disconnected);
    if (!sent && conn.fd >= 0) {
        close_connection(net, conn);
    }
}

static void poll_voucher_fulfillment(Networker& net, Connection& conn, RequestContext& request) {
    if (request.waiting_for_storage) {
        return;
    }

    auto* transfer = static_cast<VoucherFulfillment*>(request.context);
    if (!transfer || (transfer->stop != FulfillmentStop::None && !transfer->chunk)) {
        PktCode code = PEER_VOUCHER_CANCEL;
        auto reason = VoucherRedeemError::Denied;
        if (transfer && transfer->stop == FulfillmentStop::SourceDeleted) {
            code = PEER_VOUCHER_REDEEM_FAILED;
            reason = VoucherRedeemError::Missing;
        }
        if (conn.fd < 0 || queue_frame(net, conn, code, request.id, &reason, sizeof(reason))) {
            finish_request(request, conn.fd >= 0 ? RequestResult::Complete : RequestResult::Disconnected);
        }
        return;
    }

    // An encrypted frame already queued to the socket must finish before returning its buffer.
    bool stopping = transfer->stop != FulfillmentStop::None;
    if (conn.fd >= 0 && !transfer->sent && (!stopping || transfer->queued)) {
        if (!transfer->queued) {
            PktCode code = transfer->final_chunk ? PEER_VOUCHER_FINAL_CHUNK : PEER_VOUCHER_CHUNK;
            transfer->queued = queue_frame(net, conn, code, request.id, *transfer->chunk, transfer->sent);
        }
        return;
    }

    int code = conn.fd >= 0 && !stopping ? FS_BLOB_NEXT : FS_BLOB_ABORT;
    if (submit_storage_buffer(net, conn, request, code, transfer->chunk)) {
        transfer->queued = transfer->sent = false;
        if (!stopping && (code == FS_BLOB_ABORT || transfer->final_chunk)) {
            request.deadline = {};
        }
    }
}

const Handler fulfill_voucher_handler{
    receive_voucher_fulfillment,
    [](void* context, RequestResult) {
        auto* transfer = static_cast<VoucherFulfillment*>(context);
        if (transfer) {
            free_vec(transfer->chunk);
            delete transfer;
        }
    },
    handle_package_read_reply,
    poll_voucher_fulfillment,
};

}
