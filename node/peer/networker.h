/*
 * Copyright (c) 2026 Jolsho
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#pragma once
#include "pkt.h"
#include <array>
#include <chrono>
#include <deque>

namespace peer {

using Clock = std::chrono::steady_clock;

enum class RequestResult { Pending, Complete, TimedOut, Disconnected };
enum class HandlerID : uint8_t { None, Ping };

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
};

struct Connection {
    int fd = -1;
    bool initiator = false;
    bool ready = false;
    Key remote{};
    Key rx{}, tx{};
    ExchangeKeyPair handshake{};
    Packet reader;
    std::deque<Packet> writes;
    PeerRequestID next_generation = REQUEST_SLOTS;
    std::array<RequestContext, REQUEST_SLOTS> requests{};
};

class Networker {
public:
    explicit Networker(const KeyPair& identity);
    ~Networker();
    Networker(const Networker&) = delete;
    Networker& operator=(const Networker&) = delete;

    // Takes ownership of a connected socket, even on failure.
    ConnID attach(int fd, const Key& remote, bool initiator);
    bool ready(ConnID id) const;
    bool poll_once(int wait_ms);

    // The caller keeps result storage alive until the request ends.
    PeerRequestID ping(ConnID id, Ping& context, Clock::time_point deadline);

private:
    enum class FrameResult { Pending, Done, Invalid };

    struct Handler {
        FrameResult (*receive)(Networker&, Connection&, RequestContext&, PktCode, const Vec&);
        void (*cleanup)(void*, RequestResult);
    };

    static const Handler handlers[];
    static FrameResult receive_ping(Networker&, Connection&, RequestContext&, PktCode, const Vec&);
    static void finish_request(RequestContext& request, RequestResult result);

    void close_connection(Connection& conn);
    bool watch(Connection& conn, int op, bool writable);
    bool queue_frame(Connection& conn, PktCode code, PeerRequestID request, const void* body, size_t size);
    bool read_frame(Connection& conn);
    bool write_frame(Connection& conn);
    bool finish_handshake(Connection& conn);
    bool dispatch_frame(Connection& conn);

    static constexpr size_t CONNECTION_CAP = 32;
    int epoll_fd_ = -1;
    BufferStore* buffers_ = nullptr;
    KeyPair identity_;
    std::array<Connection, CONNECTION_CAP + 1> connections_{};
};

}
