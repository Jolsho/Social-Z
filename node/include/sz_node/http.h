/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#pragma once
#include "sz_node/actor.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct HttpConfig {
    uint16_t port; // Zero selects an available loopback port.
    size_t max_connections;
} HttpConfig;

// Stop and join the HTTP thread before releasing its RPC actor.
ActorThread* start_http(Actor* actor, const HttpConfig* config, uint16_t* bound_port);

#ifdef __cplusplus
}
#endif
