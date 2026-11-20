/*
 * Copyright (c) 2026 Jolsho
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#pragma once
#include "connection.h"
#include "inbox_delivery.h"
#include "vouchers.h"
#include "sz_node/fs.h"

namespace peer {

constexpr ConnID OUTBOX_PULL_ID = CONNECTION_CAP * REQUEST_SLOTS + 1;

enum class OutboxPhase { Queued, Connecting, Sending, Update, Updating, Done };

struct OutboxOffer {
    FSOutboxEntry entry;
    Key peer;
    VoucherOffer reply;
    InboxDelivery inbox_reply;
    uint64_t inbox_expires_at = 0;
    OutboxPhase phase;
    ConnID connection = 0;
};

struct Outbox {
    FSOutboxID cursor{};
    std::array<OutboxOffer, FS_OUTBOX_PAGE_CAP> page;
    size_t count = 0;
    size_t remaining = 0;
    uint16_t offers_per_turn = 0;
    bool more = false;
    bool pulling = false;
    Clock::time_point next_pull{};
};

void enable_outbox(Networker& net, uint16_t offers_per_turn = 8);
void poll_outbox(Networker& net, Clock::time_point now);
void receive_outbox(Networker& net, const Msg& msg);

}
