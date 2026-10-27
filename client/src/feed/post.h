/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#pragma once
#include "sz_common/vec.h"
#include "sz_common/codec.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef uint8_t* PostView;

#define POST_ORIGIN_OFFSET       0
#define POST_PACKAGE_HASH_OFFSET (POST_ORIGIN_OFFSET + KEY_SIZE)
#define POST_PACKAGE_KEY_OFFSET  (POST_PACKAGE_HASH_OFFSET + HASH_SIZE)
#define POST_SIZE                (POST_PACKAGE_KEY_OFFSET + KEY_SIZE)

// Packed byte fields, identical in memory and on the wire.
// Creation time and blob count are read from the package header after loading it.
static inline void post_get_originator(PostView post, Key* key) {
    memcpy(key->b, post + POST_ORIGIN_OFFSET, KEY_SIZE);
}

static inline void post_get_package_hash(PostView post, HashT* hash) {
    memcpy(hash->b, post + POST_PACKAGE_HASH_OFFSET, HASH_SIZE);
}

static inline void post_get_package_key(PostView post, Key* key) {
    memcpy(key->b, post + POST_PACKAGE_KEY_OFFSET, KEY_SIZE);
}

#ifdef __cplusplus
}
#endif
