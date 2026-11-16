/*
 * Copyright (c) 2026 Jolsho
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#pragma once
#include "pkt.h"
#include "sz_common/requests/voucher_batch.h"
#include <array>
#include <chrono>
#include <deque>
#include <vector>

namespace peer {

using Clock = std::chrono::steady_clock;

enum class RequestResult { Pending, Complete, TimedOut, Disconnected };
enum class HandlerID : uint8_t { None, Ping, SendVoucher, ReceiveVoucher };

struct Ping {
    uint8_t value;
    RequestResult result = RequestResult::Pending;
};

struct VoucherOffer {
    HashT hash{};
    RequestResult result = RequestResult::Pending;
    VoucherOfferStatus status = VOUCHER_OFFER_RETRY;
};

constexpr size_t REQUEST_SLOTS = 16;

struct RequestContext {
    PeerRequestID id = 0;
    HandlerID handler = HandlerID::None;
    void* context = nullptr;
    Clock::time_point deadline{};
    bool waiting_for_storage = false;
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
    // The actor and its channels outlive the networker.
    Networker(Actor& actor, const KeyPair& identity);
    ~Networker();
    Networker(const Networker&) = delete;
    Networker& operator=(const Networker&) = delete;

    // Takes ownership of a connected socket, even on failure.
    ConnID attach(int fd, const Key& remote, bool initiator);
    bool ready(ConnID id) const;
    bool poll_once(int wait_ms);

    // The caller keeps result storage alive until the request ends.
    PeerRequestID ping(ConnID id, Ping& context, Clock::time_point deadline);
    PeerRequestID offer_voucher(ConnID id, const VoucherSubmission& offer, VoucherOffer& context,
                                Clock::time_point deadline);
    void bind_account(const Key& account, const Key& peer);

private:
    enum class FrameResult { Pending, Done, Invalid };

    struct Handler {
        FrameResult (*receive)(Networker&, Connection&, RequestContext&, PktCode, const Vec&);
        void (*cleanup)(void*, RequestResult);
        bool (*storage_reply)(Networker&, Connection&, RequestContext&, const Msg&) = nullptr;
    };

    static const Handler handlers[];
    static FrameResult receive_ping(Networker&, Connection&, RequestContext&, PktCode, const Vec&);
    static FrameResult receive_voucher_reply(Networker&, Connection&, RequestContext&, PktCode,
                                             const Vec&);
    static FrameResult receive_voucher(Networker&, Connection&, RequestContext&, PktCode, const Vec&);
    static bool finish_voucher_admission(Networker&, Connection&, RequestContext&, const Msg&);
    static void finish_request(RequestContext& request, RequestResult result);

    PeerRequestID start_request(ConnID id, HandlerID handler, void* context,
                                Clock::time_point deadline, PktCode code,
                                const void* body, size_t size);
    bool submit_storage(Connection& conn, RequestContext& request, int code,
                        const void* prefix, size_t prefix_size, const Vec& body);
    void receive_storage(Msg& msg);
    bool queue_voucher_reply(Connection& conn, PeerRequestID id,
                             VoucherOfferStatus status, const HashT& hash);
    void close_connection(Connection& conn);
    bool watch(Connection& conn, int op, bool writable);
    bool queue_frame(Connection& conn, PktCode code, PeerRequestID request, const void* body, size_t size);
    bool read_frame(Connection& conn);
    bool write_frame(Connection& conn);
    bool finish_handshake(Connection& conn);
    bool dispatch_frame(Connection& conn);

    static constexpr size_t CONNECTION_CAP = 32;
    Actor& actor_;
    EventBuffer* events_ = nullptr;
    MsgBuffer* incoming_ = nullptr;
    MsgBuffer* outgoing_ = nullptr;
    BufferStore* buffers_ = nullptr;
    KeyPair identity_;
    std::array<Connection, CONNECTION_CAP + 1> connections_{};
    struct AccountPeer { Key account; Key peer; };
    std::vector<AccountPeer> account_peers_;
};

}
