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
    uint16_t port; // Zero selects an available port.
    size_t max_connections;
    const char* bind_ip; // NULL defaults to 127.0.0.1. Other addresses require TLS.
    const char* static_dir; // NULL disables file serving.
    const char* tls_cert; // Set both TLS paths to enable HTTPS.
    const char* tls_key;
} HttpConfig;

// Stop and join the HTTP thread before releasing its RPC actor.
ActorThread* start_http(Actor* actor, const HttpConfig* config, uint16_t* bound_port);

#ifdef __cplusplus
}
#endif
