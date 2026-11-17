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

struct VoucherFulfillment {
    uint64_t expires_at;
    Vec* chunk = nullptr;
    bool final_chunk = false;
    bool queued = false;
    bool sent = false;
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

static FrameResult begin_voucher_fulfillment(
    Networker& net, Connection& conn, RequestContext& request, PktCode code, const Vec& body) {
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
    auto* transfer = new (std::nothrow) VoucherFulfillment{voucher.expires_at};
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
    if (msg.is_wiped) {
        finish_request(request, conn.fd >= 0 ? RequestResult::Complete : RequestResult::Disconnected);
        return;
    }

    auto& transfer = *static_cast<VoucherFulfillment*>(request.context);
    request.waiting_for_storage = false;
    if (msg.data && (msg.code == FS_BLOB_MORE || msg.code == FS_BLOB_REPLY)) {
        transfer.chunk = msg.data;
        msg.data = nullptr;
        transfer.final_chunk = msg.code == FS_BLOB_REPLY;
        request.deadline = voucher_transfer_deadline(transfer.expires_at);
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
    auto& transfer = *static_cast<VoucherFulfillment*>(request.context);
    if (!transfer.chunk) {
        return;
    }

    if (conn.fd >= 0 && !transfer.sent) {
        if (!transfer.queued) {
            PktCode code = transfer.final_chunk ? PEER_VOUCHER_FINAL_CHUNK : PEER_VOUCHER_CHUNK;
            transfer.queued = queue_frame(net, conn, code, request.id, *transfer.chunk, transfer.sent);
        }
        return;
    }

    // A late reply after disconnect still transfers its buffer back with the abort.
    int code = conn.fd >= 0 ? FS_BLOB_NEXT : FS_BLOB_ABORT;
    if (submit_storage_buffer(net, conn, request, code, transfer.chunk)) {
        transfer.queued = transfer.sent = false;
        if (code == FS_BLOB_ABORT || transfer.final_chunk) {
            request.deadline = {};
        }
    }
}

const Handler fulfill_voucher_handler{
    begin_voucher_fulfillment,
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
