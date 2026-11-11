/*
 * Copyright (c) 2026 Jolsho
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#pragma once
#include "sz_node/actor.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct FS FS;

typedef struct FSConfig {
    size_t      msgs_cap;
    size_t      map_size;
    size_t      concurrent_sessions;
    size_t      allotted_space;
    const char* data_dir; // Optional base directory. NULL uses the node's normal data path.
    const Key*  local_owners; // Copied at startup.
    size_t      local_owner_count;
} FSConfig;

// Internal RPC actor messages. One active blob request per nonzero Msg.id.
// REQUEST carries one complete shared request header. PUT then receives raw DATA and END.
// GET sends its first framed chunk immediately, then one more for each NEXT.
// ABORT releases a staged upload or open reader. Every input buffer is returned separately.
// Reliable input returns preserve the id. Their code is the reply code if a reply follows,
// or the original input code when the buffer return is the only acknowledgement.
// REPLY ends the request. It contains the shared PUT or GET reply, or no body for DELETE.
// MORE carries a nonfinal GET chunk. FAILED is a terminal actor error with no wire body.
typedef enum FSBlobMessage {
    FS_BLOB_REQUEST = 100,
    FS_BLOB_DATA,
    FS_BLOB_END,
    FS_BLOB_NEXT,
    FS_BLOB_ABORT,
    FS_BLOB_REPLY,
    FS_BLOB_MORE,
    FS_BLOB_FAILED,
} FSBlobMessage;

ActorThread* start_fs(Actor* actor, FSConfig* conf);

#ifdef __cplusplus
}
#endif
