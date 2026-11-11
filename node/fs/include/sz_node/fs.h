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
} FSConfig;

ActorThread* start_fs(Actor* actor, FSConfig* conf);

#ifdef __cplusplus
}
#endif
