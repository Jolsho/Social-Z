/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "redeem_voucher.h"
#include "fulfill_voucher.h"
#include "networker.h"
#include "storage.h"
#include "sz_common/hash.h"
#include <algorithm>
#include <new>
#include <utility>

namespace peer {

enum class RedeemPhase { Reserve, Request, Receive, Write, WriteFinal, Abort, WaitCancel };

struct VoucherTransfer {
    FSVoucherID voucher;
    VoucherRedemption& result;
    Clock::time_point deadline;
    uint64_t expires_at = 0;
    RedeemPhase phase = RedeemPhase::Reserve;
    VoucherRedemption abort_result = VoucherRedemption::Disconnected;
    std::array<uint8_t, VOUCHER_SIZE> wire;
    Vec* chunk = nullptr;
    bool cancel_requested = false;
};

PeerRequestID redeem_voucher(Networker& net, ConnID id, const FSVoucherID& voucher,
                            VoucherRedemption& result, Clock::time_point deadline) {
    if (!ready(net, id)) {
        return 0;
    }
    auto* transfer = new (std::nothrow) VoucherTransfer{voucher, result, deadline};
    if (!transfer) {
        return 0;
    }
    auto initial = std::min(deadline, voucher_transfer_deadline(UINT64_MAX));
    auto* request = reserve_request(net.connections_[id], HandlerID::RedeemVoucher, transfer, initial);
    if (!request) {
        delete transfer;
        return 0;
    }
    result = VoucherRedemption::Pending;
    return request->id;
}

static void finish_redemption(RequestContext& request, VoucherRedemption result) {
    static_cast<VoucherTransfer*>(request.context)->result = result;
    finish_request(request, RequestResult::Complete);
}

static FrameResult receive_package_frame(Networker& net, Connection& conn, RequestContext& request,
                                         PktCode code, const Vec& body) {
    auto& transfer = *static_cast<VoucherTransfer*>(request.context);
    if (transfer.cancel_requested) {
        if (transfer.phase == RedeemPhase::WaitCancel && code == PEER_VOUCHER_CANCEL &&
            body.len == 1 && body.b[0] == static_cast<uint8_t>(VoucherRedeemError::Denied)) {
            finish_redemption(request, VoucherRedemption::Denied);
        }
        return FrameResult::Pending;
    }
    if (transfer.phase != RedeemPhase::Receive) {
        return FrameResult::Invalid;
    }
    if (code == PEER_VOUCHER_REDEEM_FAILED && body.len == 1) {
        switch (static_cast<VoucherRedeemError>(body.b[0])) {
            case VoucherRedeemError::Retry: transfer.abort_result = VoucherRedemption::Retry; break;
            case VoucherRedeemError::Busy: transfer.abort_result = VoucherRedemption::Busy; break;
            case VoucherRedeemError::Missing: transfer.abort_result = VoucherRedemption::Missing; break;
            case VoucherRedeemError::Denied: transfer.abort_result = VoucherRedemption::Denied; break;
            default: return FrameResult::Invalid;
        }
        transfer.phase = RedeemPhase::Abort;
        return FrameResult::Pending;
    }

    if ((code != PEER_VOUCHER_CHUNK && code != PEER_VOUCHER_FINAL_CHUNK) ||
        !set_read_paused(net, conn, true)) {
        return FrameResult::Invalid;
    }

    // One decoded chunk per socket can be outstanding to FS. Writes can still proceed.
    transfer.chunk = std::exchange(conn.reader.buff_, nullptr);
    transfer.phase = code == PEER_VOUCHER_CHUNK ? RedeemPhase::Write : RedeemPhase::WriteFinal;
    return FrameResult::Pending;
}

static void handle_package_write_reply(Networker& net, Connection& conn, RequestContext& request,
                                       Msg& msg) {
    auto& transfer = *static_cast<VoucherTransfer*>(request.context);
    if (msg.code == FS_VOUCHER_REVOKED) {
        FSVoucherID revoked;
        if (msg.data && msg.data->len == sizeof(revoked)) {
            memcpy(&revoked, msg.data->b, sizeof(revoked));
            if (revoked.recipient == transfer.voucher.recipient &&
                hash_is_equal(&revoked.packet_hash, &transfer.voucher.packet_hash)) {
                transfer.cancel_requested = true;
                request.deadline = voucher_transfer_deadline(UINT64_MAX);
            }
        }
        return; // An outstanding chunk will still get its own reply.
    }

    request.waiting_for_storage = false;
    if (!transfer.cancel_requested && transfer.phase == RedeemPhase::Reserve &&
        msg.code == FS_VOUCHER_STAGED) {
        Voucher voucher;
        transfer.phase = RedeemPhase::Abort;
        if (msg.data && msg.data->len == VOUCHER_SIZE &&
            unmarshal_voucher(msg.data->b, msg.data->len, &voucher) == VOUCHER_SIZE &&
            voucher.source_peer_key == conn.remote) {
            memcpy(transfer.wire.data(), msg.data->b, VOUCHER_SIZE);
            transfer.expires_at = voucher.expires_at;
            request.deadline = std::min(transfer.deadline, voucher_transfer_deadline(transfer.expires_at));
            transfer.phase = RedeemPhase::Request;
        } else {
            transfer.abort_result = VoucherRedemption::Denied;
        }
        return;
    }

    bool writing = transfer.phase == RedeemPhase::Write || transfer.phase == RedeemPhase::WriteFinal;
    if (writing && conn.fd >= 0 && !set_read_paused(net, conn, false)) {
        close_connection(net, conn);
    }
    if (transfer.cancel_requested) {
        return;
    }
    if (transfer.phase == RedeemPhase::Abort) {
        finish_redemption(request, transfer.abort_result);
        return;
    }
    if (writing && msg.code == FS_BLOB_DENIED) {
        transfer.cancel_requested = true;
        request.deadline = voucher_transfer_deadline(UINT64_MAX);
        return;
    }
    if (msg.code == FS_BLOB_DATA) {
        request.deadline = std::min(transfer.deadline, voucher_transfer_deadline(transfer.expires_at));
        transfer.phase = RedeemPhase::Receive;
        return;
    }

    VoucherRedemption result = VoucherRedemption::Retry;
    if (msg.code == FS_VOUCHER_STORED) {
        result = VoucherRedemption::Stored;
    } else if (msg.code == FS_BLOB_DENIED) {
        result = VoucherRedemption::Denied;
    }
    finish_redemption(request, result);
}

static void poll_voucher_redemption(Networker& net, Connection& conn, RequestContext& request) {
    if (request.waiting_for_storage) {
        return;
    }
    auto& transfer = *static_cast<VoucherTransfer*>(request.context);
    if (transfer.cancel_requested) {
        // FS already closed the write. Return any chunk still owned by the peer actor.
        if (transfer.chunk) {
            put_buff(net.buffers_, std::exchange(transfer.chunk, nullptr));
            if (conn.fd >= 0 && !set_read_paused(net, conn, false)) {
                close_connection(net, conn);
            }
        }

        if (conn.fd < 0 || transfer.phase == RedeemPhase::Request ||
            transfer.phase == RedeemPhase::Reserve || transfer.phase == RedeemPhase::Abort) {
            finish_redemption(request, VoucherRedemption::Denied);
        } else if (transfer.phase != RedeemPhase::WaitCancel) {
            auto reason = VoucherRedeemError::Denied;
            if (queue_frame(net, conn, PEER_VOUCHER_CANCEL, request.id, &reason, sizeof(reason))) {
                transfer.phase = RedeemPhase::WaitCancel;
            }
        }
        return;
    }

    if (conn.fd < 0) {
        if (transfer.phase == RedeemPhase::Reserve) {
            finish_redemption(request, VoucherRedemption::Disconnected);
            return;
        }
        transfer.phase = RedeemPhase::Abort;
    }

    switch (transfer.phase) {
        case RedeemPhase::Reserve:
            submit_storage(net, conn, request, FS_VOUCHER_STAGE,
                           &transfer.voucher, sizeof(transfer.voucher));
            break;
        case RedeemPhase::Request:
            if (queue_frame(net, conn, PEER_VOUCHER_REDEEM, request.id,
                            transfer.wire.data(), transfer.wire.size())) {
                transfer.phase = RedeemPhase::Receive;
            }
            break;
        case RedeemPhase::Write:
            submit_storage_buffer(net, conn, request, FS_BLOB_DATA, transfer.chunk);
            break;
        case RedeemPhase::WriteFinal:
            if (submit_storage_buffer(net, conn, request, FS_BLOB_END, transfer.chunk)) {
                request.deadline = {}; // All bytes have reached FS, which checks the signed expiry.
            }
            break;
        case RedeemPhase::Abort:
            if (submit_storage_buffer(net, conn, request, FS_BLOB_ABORT, transfer.chunk)) {
                request.deadline = {};
            }
            break;
        case RedeemPhase::Receive:
        case RedeemPhase::WaitCancel:
            break;
    }
}

const Handler redeem_voucher_handler{
    receive_package_frame,
    [](void* context, RequestResult) {
        auto* transfer = static_cast<VoucherTransfer*>(context);
        if (transfer->result == VoucherRedemption::Pending) {
            transfer->result = VoucherRedemption::Disconnected;
        }
        free_vec(transfer->chunk);
        delete transfer;
    },
    handle_package_write_reply,
    poll_voucher_redemption,
};

}
