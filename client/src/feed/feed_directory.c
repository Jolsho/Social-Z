/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "feed/feed_directory.h"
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

void feed_directory_destroy(FeedDirectory* directory) {
    free(directory->entries);
    *directory = (FeedDirectory){0};
}

int marshal_feed_directory(
    uint8_t* out, size_t capacity, size_t* size, const FeedDirectory* directory
) {
    if (!out || !size || !directory ||
        directory->size > UINT32_MAX ||
        directory->size > (SIZE_MAX - FEED_DIRECTORY_HEADER_SIZE) / FEED_DIRECTORY_ENTRY_SIZE ||
        (directory->size && !directory->entries)) {
        return FEED_DIRECTORY_ERR;
    }

    size_t total = FEED_DIRECTORY_HEADER_SIZE + directory->size * FEED_DIRECTORY_ENTRY_SIZE;
    if (capacity < total) {
        return FEED_DIRECTORY_ERR;
    }

    // Validate the snapshot before writing anything into the caller's buffer.
    for (size_t i = 0; i < directory->size; i++) {
        const FeedDirectoryEntry* entry = &directory->entries[i];
        if (entry->first_page_number > entry->current_page_number ||
            entry->first_recipient_page > entry->current_recipient_page ||
            (i && memcmp(directory->entries[i - 1].id.b, entry->id.b, HASH_SIZE) >= 0)) {
            return FEED_DIRECTORY_ERR;
        }
    }

    // Version and record kind are u16; the entry count is u32.
    write_uint(out, 1, 2);
    write_uint(out + 2, 4, 2);
    write_uint(out + 4, directory->size, 4);

    for (size_t i = 0; i < directory->size; i++) {
        const FeedDirectoryEntry* entry = &directory->entries[i];
        uint8_t* encoded = out + FEED_DIRECTORY_HEADER_SIZE + i * FEED_DIRECTORY_ENTRY_SIZE;

        memcpy(encoded, entry->id.b, HASH_SIZE);
        write_uint(encoded + HASH_SIZE, entry->first_page_number, 8);
        write_uint(encoded + HASH_SIZE + 8, entry->current_page_number, 8);
        write_uint(encoded + HASH_SIZE + 16, entry->first_recipient_page, 8);
        write_uint(encoded + HASH_SIZE + 24, entry->current_recipient_page, 8);
    }

    *size = total;
    return FEED_DIRECTORY_OK;
}

int parse_feed_directory(FeedDirectory* out, const uint8_t* bytes, size_t size) {
    if (!out || !bytes || size < FEED_DIRECTORY_HEADER_SIZE ||
        read_uint(bytes, 2) != 1 || read_uint(bytes + 2, 2) != 4) {
        return FEED_DIRECTORY_ERR;
    }

    size_t count = (size_t)read_uint(bytes + 4, 4);
    size_t payload_size = size - FEED_DIRECTORY_HEADER_SIZE;
    if (payload_size % FEED_DIRECTORY_ENTRY_SIZE != 0 ||
        payload_size / FEED_DIRECTORY_ENTRY_SIZE != count ||
        count > SIZE_MAX / sizeof(FeedDirectoryEntry)) {
        return FEED_DIRECTORY_ERR;
    }

    // Check untrusted fields and identity ordering before allocating replacement storage.
    const uint8_t* entries = bytes + FEED_DIRECTORY_HEADER_SIZE;
    for (size_t i = 0; i < count; i++) {
        const uint8_t* entry = entries + i * FEED_DIRECTORY_ENTRY_SIZE;
        uint64_t first = read_uint(entry + HASH_SIZE, 8);
        uint64_t current = read_uint(entry + HASH_SIZE + 8, 8);
        uint64_t first_recipient = read_uint(entry + HASH_SIZE + 16, 8);
        uint64_t current_recipient = read_uint(entry + HASH_SIZE + 24, 8);

        if (first > current || first_recipient > current_recipient ||
            (i && memcmp(entry - FEED_DIRECTORY_ENTRY_SIZE, entry, HASH_SIZE) >= 0)) {
            return FEED_DIRECTORY_ERR;
        }
    }

    FeedDirectory directory = {.size = count};
    if (count) {
        directory.entries = malloc(count * sizeof(*directory.entries));
        if (!directory.entries) {
            return FEED_DIRECTORY_ERR;
        }
    }

    for (size_t i = 0; i < count; i++) {
        const uint8_t* encoded = entries + i * FEED_DIRECTORY_ENTRY_SIZE;
        FeedDirectoryEntry* entry = &directory.entries[i];

        memcpy(entry->id.b, encoded, HASH_SIZE);
        entry->first_page_number = read_uint(encoded + HASH_SIZE, 8);
        entry->current_page_number = read_uint(encoded + HASH_SIZE + 8, 8);
        entry->first_recipient_page = read_uint(encoded + HASH_SIZE + 16, 8);
        entry->current_recipient_page = read_uint(encoded + HASH_SIZE + 24, 8);
    }

    // Input may refer to the previous allocation, so release it only after copying.
    feed_directory_destroy(out);
    *out = directory;
    return FEED_DIRECTORY_OK;
}
