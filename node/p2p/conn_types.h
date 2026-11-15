/*
 * Copyright (c) 2026 Jolsho
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#pragma once
#include "sz_common/codec.h"
#include "pkt.h"
#include <array>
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

struct OutboxOffer;

static constexpr size_t PEER_REQUEST_CAP = 8;
static constexpr PeerRequestID PEER_REQUEST_GENERATION = 2 * PEER_REQUEST_CAP;

// Low bit identifies the opener, the next three identify the slot, and the rest are a generation.
inline size_t peer_request_index(PeerRequestID id) {
    return (id / 2) % PEER_REQUEST_CAP;
}

struct PeerRequest {
    PeerRequestID id = 0;
    OutboxOffer* offer = nullptr; // The current outbox page owns this storage until the slot clears.
};

struct DirectPacket {
    Msg msg;
    PeerRequestID request_id;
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
    std::deque<DirectPacket> direct_packets_;
    int          sending_id_ = -1; // Active broadcast ID, direct packet, or handshake.
    Packet      wpkt_;
    Packet      rpkt_;
    bool outbound_ = false;
    PeerRequestID next_request_ = PEER_REQUEST_GENERATION;
    std::array<PeerRequest, PEER_REQUEST_CAP> requests_{};
    PeerRequestID admitting_offer_ = 0; // Holds the connection slot until FS replies.

    std::chrono::steady_clock::time_point deadline_;
};
