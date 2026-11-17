/*
 * Copyright (c) 2026 Jolsho
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#pragma once
#include "sz_node/actor.h"

namespace peer {

struct Networker;
struct Connection;
struct RequestContext;

bool queue_storage(Networker& net, ConnID id, int code, const void* prefix, size_t prefix_size,
                   const Vec* body = nullptr);
bool submit_storage(Networker& net, Connection& conn, RequestContext& request, int code,
                    const void* prefix, size_t prefix_size, const Vec& body);
// Transfer the filled chunk back to storage when its send completes or is cancelled.
bool return_storage_chunk(Networker& net, Connection& conn, RequestContext& request,
                          int code, Vec*& chunk);
void receive_storage(Networker& net, Msg& msg);

}
