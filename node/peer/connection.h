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

// Takes ownership of a connected socket, even on failure.
ConnID attach(Networker& net, int fd, const Key& remote, bool initiator);
bool ready(const Networker& net, ConnID id);
void close_connection(Networker& net, Connection& conn);

bool queue_frame(Networker& net, Connection& conn, PktCode code, PeerRequestID request,
                 const void* body, size_t size);
bool read_frame(Networker& net, Connection& conn);
bool write_frame(Networker& net, Connection& conn);

}
