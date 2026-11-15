/*
 * Copyright (c) 2026 Jolsho
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#pragma once
#include "sz_common/codec.h"
#include "pkt.h"
#include <chrono>
#include <deque>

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

    std::chrono::steady_clock::time_point deadline_;
};
