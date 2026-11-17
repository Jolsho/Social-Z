/*
 * Copyright (c) 2026 Jolsho
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#pragma once
#include "connection.h"
#include "outbox.h"
#include "redemptions.h"
#include "sz_node/utils/key.hpp"
#include <netinet/in.h>
#include <unordered_map>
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
    int listener_ = -1;
    std::array<Connection, CONNECTION_CAP + 1> connections_{};

    // A zero port means the key is trusted for inbound connections and has no dial address.
    std::unordered_map<Key, sockaddr_in, KeyHash> peers_;
    std::vector<AccountPeer> account_peers_;
    Outbox outbox_;
    Redemptions redemptions_;
};

bool poll_once(Networker& net, int wait_ms);
void bind_account(Networker& net, const Key& account, const Key& peer);
const Key* account_peer(const Networker& net, const Key& account);

}
