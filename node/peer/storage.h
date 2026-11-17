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
                    const void* prefix, size_t prefix_size, const Vec* body = nullptr);
// Transfer ownership of the buffer to FS on successful submission.
bool submit_storage_buffer(Networker& net, Connection& conn, RequestContext& request,
                           int code, Vec*& buffer);
void receive_storage(Networker& net, Msg& msg);

}
