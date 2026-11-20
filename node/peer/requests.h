/*
 * Copyright (c) 2026 Jolsho
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#pragma once
#include "pkt.h"
#include <chrono>

namespace peer {

using Clock = std::chrono::steady_clock;

enum class RequestResult { Pending, Complete, TimedOut, Disconnected };
enum class HandlerID : uint8_t {
    None, Ping, SendVoucher, ReceiveVoucher, FulfillVoucher, RedeemVoucher,
    SendInboxDelivery, ReceiveInboxDelivery,
};
enum class FrameResult { Pending, Done, Invalid };

struct Networker;
struct Connection;

struct Ping {
    uint8_t value;
    RequestResult result = RequestResult::Pending;
};

constexpr size_t REQUEST_SLOTS = 16;

struct RequestContext {
    PeerRequestID id = 0;
    HandlerID handler = HandlerID::None;
    void* context = nullptr;
    Clock::time_point deadline{};
    bool waiting_for_storage = false;
};

struct Handler {
    FrameResult (*receive)(Networker&, Connection&, RequestContext&, PktCode, const Vec&);
    void (*cleanup)(void*, RequestResult);
    void (*storage_reply)(Networker&, Connection&, RequestContext&, Msg&) = nullptr;
    void (*poll)(Networker&, Connection&, RequestContext&) = nullptr;
};

const Handler& request_handler(HandlerID id);
void finish_request(RequestContext& request, RequestResult result);
bool dispatch_frame(Networker& net, Connection& conn);
RequestContext* reserve_request(Connection& conn, HandlerID handler, void* context,
                                Clock::time_point deadline);

PeerRequestID start_request(Networker& net, ConnID id, HandlerID handler, void* context,
                            Clock::time_point deadline, PktCode code, const void* body, size_t size);

// The caller keeps result storage alive until the request ends.
PeerRequestID ping(Networker& net, ConnID id, Ping& context, Clock::time_point deadline);

}
