/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#pragma once
#include "requests.h"
#include "sz_node/fs.h"

namespace peer {

enum class VoucherRedemption { Pending, Stored, Retry, Busy, Missing, Denied, Disconnected };

extern const Handler redeem_voucher_handler;

// Use an authenticated connection to the source. Keep result alive until it settles.
PeerRequestID redeem_voucher(Networker& net, ConnID id, const FSVoucherID& voucher,
                            VoucherRedemption& result, Clock::time_point deadline);

}
