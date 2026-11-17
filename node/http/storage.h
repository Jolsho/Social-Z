/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#pragma once
#include "sz_common/buffers.h"
#include "sz_node/msgT.h"

struct HttpConnection;

// Queue one FS step. A closed socket can still need to settle the read or upload.
void submit_blob_step(BufferStore* buffers, MsgBuffer* outgoing, ConnID id,
                      HttpConnection& connection);
void handle_blob_reply(BufferStore* buffers, HttpConnection& connection, Msg& msg);
