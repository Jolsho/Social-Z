/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#pragma once
#include "outbox.h"
#include "redeem_voucher.h"

namespace peer {

constexpr ConnID REDEMPTION_PULL_ID = OUTBOX_PULL_ID + FS_OUTBOX_PAGE_CAP + 1;

enum class RedemptionPhase { Queued, Connecting, Receiving, Update, Updating, Done };

struct RedemptionJob {
    FSRedemptionEntry entry;
    ConnID connection = 0;
    RedemptionPhase phase = RedemptionPhase::Queued;
    VoucherRedemption result = VoucherRedemption::Retry;
};

struct Redemptions {
    std::array<RedemptionJob, FS_REDEMPTION_PAGE_CAP> jobs;
    FSVoucherID cursor{};
    size_t count = 0;
    uint16_t limit = 0;
    bool pulling = false;
    Clock::time_point next_pull{};
};

// Start up to this many jobs per batch, bounded by FS_REDEMPTION_PAGE_CAP.
void enable_redemptions(Networker& net, uint16_t limit = 4);
void poll_redemptions(Networker& net, Clock::time_point now);
void receive_redemptions(Networker& net, const Msg& msg);

}
