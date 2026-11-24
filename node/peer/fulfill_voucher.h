/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#pragma once
#include "requests.h"

namespace peer {

// All frames use the same request ID. The final chunk also carries ciphertext.
enum : PktCode {
    PEER_VOUCHER_REDEEM = 22,      // One encoded Voucher.
    PEER_VOUCHER_CHUNK = 23,       // Raw package ciphertext.
    PEER_VOUCHER_FINAL_CHUNK = 24, // Last ciphertext bytes.
    PEER_VOUCHER_REDEEM_FAILED = 25, // One VoucherRedeemError byte.
    PEER_VOUCHER_CANCEL = 28,       // Denied byte, echoed after the source stops.
};

enum class VoucherRedeemError : uint8_t { Retry = 1, Busy, Missing, Denied };

Clock::time_point voucher_transfer_deadline(uint64_t expires_at);
extern const Handler fulfill_voucher_handler;

}
