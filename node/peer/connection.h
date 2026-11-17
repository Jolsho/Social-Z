/*
 * Copyright (c) 2026 Jolsho
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#pragma once
#include "requests.h"
#include <array>
#include <deque>

namespace peer {

constexpr size_t CONNECTION_CAP = 32;

struct FrameWrite {
    Packet packet;
    // A request-owned buffer stays alive until the frame is sent or the socket closes.
    bool* sent = nullptr;
};

struct Connection {
    int fd = -1;
    bool initiator = false;
    bool ready = false;
    bool connecting = false;
    bool read_paused = false;
    Clock::time_point handshake_deadline{};
    Key remote{};
    Key rx{}, tx{};
    ExchangeKeyPair handshake{};
    Packet reader;
    std::deque<FrameWrite> writes;
    PeerRequestID next_generation = REQUEST_SLOTS;
    std::array<RequestContext, REQUEST_SLOTS> requests{};
};

// Takes ownership of a connected socket, even on failure.
ConnID attach(Networker& net, int fd, const Key& remote, bool initiator);
// The first handshake frame supplies the key to check against the trusted peer list.
ConnID attach_incoming(Networker& net, int fd);
bool ready(const Networker& net, ConnID id);
void close_connection(Networker& net, Connection& conn);
bool set_read_paused(Networker& net, Connection& conn, bool paused);

bool queue_frame(Networker& net, Connection& conn, PktCode code, PeerRequestID request,
                 const void* body, size_t size);
bool queue_frame(Networker& net, Connection& conn, PktCode code, PeerRequestID request,
                 Vec& body, bool& sent);
bool read_frame(Networker& net, Connection& conn);
bool write_frame(Networker& net, Connection& conn);

}
