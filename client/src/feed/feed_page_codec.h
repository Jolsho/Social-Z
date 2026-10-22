/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#pragma once

#include "feed/feed_page.h"

/* V1, kind 3: page index:u64, post count:u32, feed ID:32 bytes, then post metadata.
 * Parsing checks the expected feed ID to reject valid ciphertext from another feed.
 * Wire timestamps and blob counts are big-endian; PostView timestamps remain native in memory.
 * Marshaling trusts post contents validated when appended or parsed.
 * Parse output must be zero-initialized or initialized with feed_page_init().
 * Parsing copies borrowed input and replaces the old page only on success.
 * Return FEED_PAGE_OK or FEED_PAGE_ERR; failed calls leave outputs unchanged.
 */
int marshal_feed_page(
    uint8_t* out,
    size_t capacity,
    size_t* size,
    const FeedPage* page,
    const HashT* feed_id
);

int parse_feed_page(
    FeedPage* out,
    const uint8_t* bytes,
    size_t size,
    const HashT* feed_id
);
