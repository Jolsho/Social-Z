/*
 * Copyright (c) 2026 Jolsho
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#pragma once
#include "sz_common/codec.h"
#include "sz_common/requests/voucher_batch.h"
#include "pkt.h"
#include <chrono>
#include <deque>
#include <optional>

namespace  conn {
enum class Status : uint8_t {
    CryptoSyn,
    CryptoSynAck,
    CryptoAck,
    Live,
    Dead,
    Failed,
};
}

struct ConnKeys {
    Key         remote_auth_;
    Key         remote_session_;
    Key         rx_;
    Key         tx_;
    ExchangeKeyPair session_;
};

struct VoucherOfferAttempt {
    HashT hash;
    std::optional<VoucherOfferStatus> reply;
};

struct Connection {
    int         fd_ = -1;
    uint32_t    events_;

    ConnID          id_;

    uint8_t         version_ = 1;
    conn::Status    status_ = conn::Status::Dead;
    uint8_t         failure_count_;

    ConnKeys        keys_;

    std::deque<int> pending_ids_;
    std::deque<Msg> direct_packets_;
    int          sending_id_ = -1; // Active broadcast ID, direct packet, or handshake.
    Packet      wpkt_;
    Packet      rpkt_;
    std::optional<VoucherOfferAttempt> outgoing_offer_;
    bool admitting_offer_ = false; // Holds the connection slot until FS replies.

    std::chrono::steady_clock::time_point deadline_;
};
