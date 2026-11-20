/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#pragma once
#include "sz_node/actor.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct PeerAddress {
    Key key;
    char ip[16];
    uint16_t port; // Zero trusts incoming connections without assigning an outbound address.
} PeerAddress;

typedef struct PeerAccountRoute {
    Key account;
    Key peer;
} PeerAccountRoute;

typedef struct PeerConfig {
    const KeyPair* identity;
    const char* bind_ip; // NULL defaults to loopback.
    uint16_t port; // Zero selects an available port.
    const PeerAddress* peers;
    size_t peer_count;
    const PeerAccountRoute* account_routes;
    size_t account_route_count;
    bool deliver_vouchers; // Run outbox delivery and voucher redemption against a compatible storage actor.
    uint16_t offers_per_turn; // Zero defaults to eight.
    uint16_t redemptions_per_batch; // Zero defaults to four. Supported range is one to eight.
} PeerConfig;

// Copies configuration before returning. Stop and join the thread before releasing its actor.
ActorThread* start_peer(Actor* actor, const PeerConfig* config, uint16_t* bound_port);

#ifdef __cplusplus
}
#endif
