/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#undef malloc
#include "feed/feed_directory.h"
#include <assert.h>
#include <stdbool.h>
#include <stdlib.h>

static bool fail_allocation;

void* feed_directory_test_malloc(size_t size) {
    return fail_allocation ? NULL : malloc(size);
}

static void directory_format(void) {
    FeedDirectoryEntry entries[] = {
        {
            .id = {{0x12}},
            .first_page_number = UINT64_C(0x0102030405060708),
            .current_page_number = UINT64_MAX,
            .first_recipient_page = 5,
            .current_recipient_page = 9,
        },
        {.id = {{0x34}}},
    };
    FeedDirectory input = {.entries = entries, .size = 2}, parsed = {0};
    uint8_t bytes[FEED_DIRECTORY_HEADER_SIZE + 2 * FEED_DIRECTORY_ENTRY_SIZE];
    size_t size;
    assert(marshal_feed_directory(bytes, sizeof(bytes), &size, &input) == FEED_DIRECTORY_OK);

    // Independent wire bytes catch padding, count encoding, field order, and endianness.
    uint8_t expected[sizeof(bytes)] = {0, 1, 0, 4, 0, 0, 0, 2};
    expected[8] = 0x12;
    const uint8_t first[] = {1, 2, 3, 4, 5, 6, 7, 8};
    memcpy(expected + 40, first, sizeof(first));
    memset(expected + 48, 0xff, 8);
    expected[63] = 5;
    expected[71] = 9;
    expected[72] = 0x34;
    assert(size == sizeof(bytes) && memcmp(bytes, expected, size) == 0);

    assert(parse_feed_directory(&parsed, bytes, size) == FEED_DIRECTORY_OK);
    memset(bytes, 0, sizeof(bytes)); // The parser must not retain borrowed input.
    assert(parsed.size == 2 && parsed.entries != entries);
    assert(parsed.entries[0].first_page_number == entries[0].first_page_number);
    assert(parsed.entries[0].current_page_number == UINT64_MAX);
    assert(parsed.entries[0].first_recipient_page == 5);
    assert(parsed.entries[0].current_recipient_page == 9);
    assert(memcmp(parsed.entries[1].id.b, entries[1].id.b, HASH_SIZE) == 0);

    // An empty directory is valid and releases previously loaded entries.
    FeedDirectory empty = {0};
    assert(marshal_feed_directory(bytes, sizeof(bytes), &size, &empty) == FEED_DIRECTORY_OK);
    assert(size == FEED_DIRECTORY_HEADER_SIZE);
    assert(parse_feed_directory(&parsed, bytes, size) == FEED_DIRECTORY_OK);
    assert(!parsed.entries && !parsed.size);
    feed_directory_destroy(&parsed);
}

static void rejected_directory(
    FeedDirectory* directory, const uint8_t* bytes, size_t size
) {
    FeedDirectory before = *directory;
    FeedDirectoryEntry saved = directory->entries[0];
    assert(parse_feed_directory(directory, bytes, size) == FEED_DIRECTORY_ERR);
    assert(directory->entries == before.entries && directory->size == before.size);
    assert(memcmp(directory->entries[0].id.b, saved.id.b, HASH_SIZE) == 0);
    assert(directory->entries[0].first_page_number == saved.first_page_number);
    assert(directory->entries[0].current_page_number == saved.current_page_number);
    assert(directory->entries[0].first_recipient_page == saved.first_recipient_page);
    assert(directory->entries[0].current_recipient_page == saved.current_recipient_page);
}

static void malformed_directories(void) {
    FeedDirectoryEntry entries[] = {
        {.id = {{1}}, .first_page_number = 3, .current_page_number = 5,
         .first_recipient_page = 3, .current_recipient_page = 5},
        {.id = {{2}}},
    };
    FeedDirectory input = {.entries = entries, .size = 2}, parsed = {0};
    uint8_t bytes[FEED_DIRECTORY_HEADER_SIZE + 2 * FEED_DIRECTORY_ENTRY_SIZE + 1];
    size_t size;
    assert(marshal_feed_directory(bytes, sizeof(bytes), &size, &input) == FEED_DIRECTORY_OK);
    assert(parse_feed_directory(&parsed, bytes, size) == FEED_DIRECTORY_OK);

    for (size_t length = 0; length < size; length++) {
        rejected_directory(&parsed, bytes, length);
    }
    rejected_directory(&parsed, bytes, size + 1);
    rejected_directory(&parsed, NULL, size);

    // Unsupported version/kind, wrong count, and reversed post/recipient page ranges.
    const size_t fields[] = {1, 3, 7, 47, 63};
    const uint8_t invalid[] = {2, 3, 3, 6, 6};
    for (size_t i = 0; i < sizeof(fields) / sizeof(fields[0]); i++) {
        uint8_t saved = bytes[fields[i]];
        bytes[fields[i]] = invalid[i];
        rejected_directory(&parsed, bytes, size);
        bytes[fields[i]] = saved;
    }

    bytes[72] = 1; // Duplicate feed ID.
    rejected_directory(&parsed, bytes, size);
    bytes[72] = 0; // Out-of-order feed ID.
    rejected_directory(&parsed, bytes, size);
    bytes[72] = 2;

    fail_allocation = true;
    rejected_directory(&parsed, bytes, size);
    fail_allocation = false;

    // Marshaling rejects invalid snapshots and insufficient capacity before writing.
    memset(bytes, 0xa5, sizeof(bytes));
    size_t unchanged = 999;
    assert(marshal_feed_directory(bytes, size - 1, &unchanged, &input) == FEED_DIRECTORY_ERR);
    entries[1].id = entries[0].id;
    assert(marshal_feed_directory(bytes, sizeof(bytes), &unchanged, &input) == FEED_DIRECTORY_ERR);
    assert(unchanged == 999);
    for (size_t i = 0; i < sizeof(bytes); i++) {
        assert(bytes[i] == 0xa5);
    }

    feed_directory_destroy(&parsed);
}

int main(void) {
    directory_format();
    malformed_directories();
    return 0;
}
