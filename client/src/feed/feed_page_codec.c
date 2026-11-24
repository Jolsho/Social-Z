/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "feed/feed_page_codec.h"
#include <stdlib.h>

static uint64_t read_uint(const uint8_t* bytes, size_t size) {
    uint64_t value = 0;

    for (size_t i = 0; i < size; i++) {
        value = (value << 8) | bytes[i];
    }

    return value;
}

static void write_uint(uint8_t* bytes, uint64_t value, size_t size) {
    while (size > 0) {
        bytes[--size] = (uint8_t)value;
        value >>= 8;
    }
}

int marshal_feed_page(
    uint8_t* out,
    size_t capacity,
    size_t* size,
    const FeedPage* page,
    const HashT* feed_id
) {
    if (!out || !size || !page || !feed_id ||
        page->size > page->cap || page->cap > FEED_PAGE_MAX_POSTS ||
        (page->size && !page->posts)) {
        return FEED_PAGE_ERR;
    }

    size_t total = FEED_PAGE_HEADER_SIZE + page->size * POST_SIZE;
    if (capacity < total) {
        return FEED_PAGE_ERR;
    }

    // Big-endian u16 fields: version 1, then record kind 3 (feed page).
    write_uint(out, 1, 2);
    write_uint(out + 2, 3, 2);
    write_uint(out + 4, page->page_number, 8);
    write_uint(out + 12, page->size, 4);
    memcpy(out + 16, feed_id->b, HASH_SIZE);
    write_uint(out + 16 + HASH_SIZE, page->next_post_number, 8);

    // Post numbers in the entries are already encoded in big-endian order.
    if (page->size) {
        memcpy(out + FEED_PAGE_HEADER_SIZE, page->posts, page->size * POST_SIZE);
    }

    *size = total;
    return FEED_PAGE_OK;
}

int parse_feed_page(
    FeedPage* out,
    const uint8_t* bytes,
    size_t size,
    const HashT* feed_id
) {
    if (!out || !bytes || !feed_id || size < FEED_PAGE_HEADER_SIZE || size > FEED_PAGE_MAX_SIZE) {
        return FEED_PAGE_ERR;
    }

    if (read_uint(bytes, 2) != 1 || read_uint(bytes + 2, 2) != 3 ||
        memcmp(bytes + 16, feed_id->b, HASH_SIZE) != 0) {
        return FEED_PAGE_ERR;
    }

    size_t payload_size = size - FEED_PAGE_HEADER_SIZE;
    const uint8_t* payload = bytes + FEED_PAGE_HEADER_SIZE;
    size_t count;

    // Check record boundaries and count before replacing the caller's page.
    if (feed_page_count_posts(payload, payload_size, &count) != FEED_PAGE_OK ||
        count != read_uint(bytes + 12, 4)) {
        return FEED_PAGE_ERR;
    }

    FeedPage page = {0};
    page.page_number = read_uint(bytes + 4, 8);
    page.next_post_number = read_uint(bytes + 16 + HASH_SIZE, 8);
    page.cap = count ? count : 1;
    page.posts = malloc(page.cap * POST_SIZE);
    if (!page.posts) {
        return FEED_PAGE_ERR;
    }

    if (payload_size) {
        memcpy(page.posts, payload, payload_size);
    }

    page.size = count;

    feed_page_destroy(out);
    *out = page;

    return FEED_PAGE_OK;
}
