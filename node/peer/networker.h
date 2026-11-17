/*
 * Copyright (c) 2026 Jolsho
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#pragma once
#include "connection.h"
#include "outbox.h"
#include <vector>

namespace peer {

struct AccountPeer {
    Key account;
    Key peer;
};

struct Networker {
    // The actor and its channels outlive the networker.
    Networker(Actor& actor, const KeyPair& identity);
    ~Networker();
    Networker(const Networker&) = delete;
    Networker& operator=(const Networker&) = delete;

    Actor& actor_;
    EventBuffer* events_ = nullptr;
    MsgBuffer* incoming_ = nullptr;
    MsgBuffer* outgoing_ = nullptr;
    BufferStore* buffers_ = nullptr;

    KeyPair identity_;
    std::array<Connection, CONNECTION_CAP + 1> connections_{};

    std::vector<AccountPeer> account_peers_;
    Outbox outbox_;
};

bool poll_once(Networker& net, int wait_ms);
void bind_account(Networker& net, const Key& account, const Key& peer);
const Key* account_peer(const Networker& net, const Key& account);

}
