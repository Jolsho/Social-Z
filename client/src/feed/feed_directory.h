/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#pragma once

#include "sz_common/codec.h"

#define FEED_DIRECTORY_OK 0
#define FEED_DIRECTORY_ERR -1
#define FEED_DIRECTORY_HEADER_SIZE 8
#define FEED_DIRECTORY_ENTRY_SIZE (HASH_SIZE + 8 + 8 + 1)

typedef enum FeedAudience {
    FEED_AUDIENCE_SELECTED = 0, // An empty selected list delivers to nobody.
    FEED_AUDIENCE_ALL = 1,
} FeedAudience;

typedef struct FeedDirectoryEntry {
    HashT id;
    uint64_t first_page_number;
    uint64_t current_page_number;
    FeedAudience audience;
} FeedDirectoryEntry;

typedef struct FeedDirectory {
    // Sorted by feed ID bytes, without duplicates; contains metadata, not loaded pages.
    FeedDirectoryEntry* entries;
    size_t size;
} FeedDirectory;

// Releases entries owned by a parsed directory; zero initialization is also valid.
void feed_directory_destroy(FeedDirectory* directory);

/* Plaintext V1, kind 4: count:u32, then entries of ID:32 bytes, first:u64,
 * current:u64, audience:u8. All integers are big-endian, with no struct padding.
 * SELECTED uses this feed's recipient list; ALL uses the global recipient directory.
 * Their page formats and labels are separate from this directory.
 * Marshaling borrows entries. Output must not overlap them.
 * Parsing copies borrowed bytes into owned entries and replaces out only on success.
 * out must be zero-initialized or a previously parsed directory.
 * Failed calls leave outputs unchanged. Return FEED_DIRECTORY_OK or FEED_DIRECTORY_ERR.
 */
int marshal_feed_directory(
    uint8_t* out, size_t capacity, size_t* size, const FeedDirectory* directory
);

int parse_feed_directory(
    FeedDirectory* out, const uint8_t* bytes, size_t size
);
