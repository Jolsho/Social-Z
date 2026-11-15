/*
 * Copyright (c) 2026 Jolsho
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#pragma once
#include "sz_node/p2p.h"
#include "conn_types.h"
#include "citizens.h"
#include "messenger.h"
#include "sz_node/utils/accumulator.h"
#include <array>


static constexpr size_t MAX_CONNECTIONS     = 32;
static constexpr size_t CONNECTION_TIMEOUT  = 20;
static constexpr size_t NEGOTIATION_TIMEOUT = 5;

class P2P {
    P2PConfig conf_;

public:
    LogAccumulator*     logr_;
    Messenger           messenger_;

    // MSGING
    Actor*              chans_;
    BufferStore*        buffers_;

    // TCP SERVER
    int                                             listen_fd_ = -1;
    KeyPair                                         keys_;
    std::array<Connection, MAX_CONNECTIONS + 1>     connections_{};
    std::unordered_map<Key, ConnID, KeyHash>        key_to_conn_;
    CitizenMap                                      citizens_;
    std::unordered_map<Key, Key, KeyHash>           voucher_forwarders_; // Account to trusted peer.

    MsgBuffer*  free_out_msgs_;
    MsgBuffer*  in_msgs_;
    EventBuffer* events_;



    P2P(Actor* chan, P2PConfig* conf) :
        conf_(*conf),
        messenger_(conf->wave, conf->broad_msgs),
        chans_(chan)
    {
        buffers_ = new_buffer_store(nullptr);
        logr_ = buffers_ ? new_accumulator("P2P", 1, buffers_, ACTOR_P2P) : nullptr;
        size_t capacity = conf_.msgs_cap ? conf_.msgs_cap : MAX_CONNECTIONS;
        in_msgs_ = new_msg_buffer(capacity);
        free_out_msgs_ = new_msg_buffer(capacity);
        events_ = new_event_buffer(MAX_CONNECTIONS + 1);
    }

    ~P2P();
    void poll_loop();
    bool poll_once(int timeout_ms);
    int start_server();


    // KINDA PRIVATE
    void remove_socket(ConnID id);
    ConnID add_socket(int sock_fd, const Key pubkey, bool is_inbound);
    std::optional<Error> connect(Key& pubkey, ConnID* id);

    // On acceptance, P2P takes msg.data. Socket completion is independent of peer acknowledgement.
    bool queue_peer_packet(ConnID id, Msg& msg);
    void return_peer_packet(Msg& msg, int result);
    // Takes the offer on success. A connection holds one attempt until its reply is consumed.
    bool queue_voucher_offer(ConnID id, Vec*& offer);
    Error handle_voucher_packet(Connection& conn, PktCode code);
    void return_voucher_admission(Msg& msg);
    Error handle_msg(Msg* msg);
    void handle_error(Error e);
    Error p2p_protocols(Connection& c);

    Error readable_conn(Connection& conn);
    Error writeable_conn(Connection& conn);

};
