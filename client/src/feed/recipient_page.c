/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "feed/recipient_page.h"
#include <stdlib.h>

enum { RECIPIENT_ENTRY_HEADER_SIZE = KEY_SIZE + 4 };

static uint64_t read_recipient_uint(const uint8_t* bytes, size_t size) {
    uint64_t value = 0;

    for (size_t i = 0; i < size; i++) {
        value = (value << 8) | bytes[i];
    }

    return value;
}

static void write_recipient_uint(uint8_t* bytes, uint64_t value, size_t size) {
    while (size > 0) {
        bytes[--size] = (uint8_t)value;
        value >>= 8;
    }
}

void recipient_page_destroy(RecipientPage* page) {
    free(page->permission_storage);
    free(page->recipients);
    *page = (RecipientPage){0};
}

void recipient_list_destroy(RecipientList* list) {
    for (size_t i = 0; i < list->size; i++) {
        recipient_page_destroy(&list->pages[i]);
    }
    free(list->pages);
    *list = (RecipientList){0};
}

size_t recipient_page_size(const RecipientPage* page) {
    if (!page || page->size > UINT32_MAX || (page->size && !page->recipients)) {
        return 0;
    }

    size_t total = RECIPIENT_PAGE_HEADER_SIZE;
    for (size_t i = 0; i < page->size; i++) {
        const FeedRecipient* recipient = &page->recipients[i];
        if (!recipient->permission_count || !recipient->permissions) {
            return 0;
        }

        uint64_t entry_size = RECIPIENT_ENTRY_HEADER_SIZE +
            (uint64_t)recipient->permission_count * FEED_PERMISSION_SIZE;
        if (entry_size > SIZE_MAX - total) {
            return 0;
        }
        total += (size_t)entry_size;

        for (size_t j = 0; j < recipient->permission_count; j++) {
            const Perm* permission = &recipient->permissions[j];
            if (permission->kind != PERMISSION_FEED ||
                memcmp(permission->giver.b, recipient->public_key.b, KEY_SIZE) != 0) {
                return 0;
            }
        }
    }

    return total;
}

int marshal_recipient_page(
    uint8_t* out, size_t capacity, size_t* size, const RecipientPage* page
) {
    size_t total = recipient_page_size(page);
    if (!out || !size || !total || capacity < total) {
        return -1;
    }

    // Match the feed-page header layout; kind 7 distinguishes recipient pages.
    write_recipient_uint(out, 1, 2);
    write_recipient_uint(out + 2, 7, 2);
    write_recipient_uint(out + 4, page->page_number, 8);
    write_recipient_uint(out + 12, page->size, 4);
    memcpy(out + 16, page->feed_id.b, HASH_SIZE);

    uint8_t* cursor = out + RECIPIENT_PAGE_HEADER_SIZE;
    for (size_t i = 0; i < page->size; i++) {
        const FeedRecipient* recipient = &page->recipients[i];
        memcpy(cursor, recipient->public_key.b, KEY_SIZE);
        write_recipient_uint(cursor + KEY_SIZE, recipient->permission_count, 4);
        cursor += RECIPIENT_ENTRY_HEADER_SIZE;

        for (size_t j = 0; j < recipient->permission_count; j++) {
            cursor += marshal_perm(cursor, &recipient->permissions[j]);
        }
    }

    *size = total;
    return 0;
}

int parse_recipient_page(
    RecipientPage* out, const uint8_t* bytes, size_t size,
    const HashT* feed_id, const Key* owner
) {
    if (!out || !bytes || !feed_id || !owner || size < RECIPIENT_PAGE_HEADER_SIZE ||
        read_recipient_uint(bytes, 2) != 1 || read_recipient_uint(bytes + 2, 2) != 7 ||
        memcmp(bytes + 16, feed_id->b, HASH_SIZE) != 0) {
        return -1;
    }

    size_t count = (size_t)read_recipient_uint(bytes + 12, 4);
    if (count > (size - RECIPIENT_PAGE_HEADER_SIZE) /
            (RECIPIENT_ENTRY_HEADER_SIZE + FEED_PERMISSION_SIZE) ||
        count > SIZE_MAX / sizeof(FeedRecipient)) {
        return -1;
    }

    // Scan lengths first to reserve one flat permission array, rather than allocating per recipient.
    size_t cursor = RECIPIENT_PAGE_HEADER_SIZE;
    size_t permission_count = 0;
    for (size_t i = 0; i < count; i++) {
        if (size - cursor < RECIPIENT_ENTRY_HEADER_SIZE) {
            return -1;
        }
        size_t entries = (size_t)read_recipient_uint(bytes + cursor + KEY_SIZE, 4);
        cursor += RECIPIENT_ENTRY_HEADER_SIZE;
        if (!entries || entries > (size - cursor) / FEED_PERMISSION_SIZE) {
            return -1;
        }

        permission_count += entries;
        cursor += entries * FEED_PERMISSION_SIZE;
    }
    if (cursor != size || permission_count > SIZE_MAX / sizeof(Perm)) {
        return -1;
    }

    RecipientPage page = {
        .feed_id = *feed_id,
        .page_number = read_recipient_uint(bytes + 4, 8),
        .size = count,
    };
    if (count) {
        page.recipients = malloc(count * sizeof(FeedRecipient));
        page.permission_storage = malloc(permission_count * sizeof(Perm));
        if (!page.recipients || !page.permission_storage) {
            goto invalid_page;
        }
    }

    // Decode into staging. No borrowed bytes or partially parsed records reach the live page.
    cursor = RECIPIENT_PAGE_HEADER_SIZE;
    size_t permission_offset = 0;
    for (size_t i = 0; i < count; i++) {
        FeedRecipient* recipient = &page.recipients[i];
        memcpy(recipient->public_key.b, bytes + cursor, KEY_SIZE);
        recipient->permission_count = (uint32_t)read_recipient_uint(bytes + cursor + KEY_SIZE, 4);
        recipient->permissions = page.permission_storage + permission_offset;
        cursor += RECIPIENT_ENTRY_HEADER_SIZE;

        for (size_t j = 0; j < recipient->permission_count; j++) {
            Perm* permission = &recipient->permissions[j];
            if (unmarshal_perm(bytes + cursor, FEED_PERMISSION_SIZE, permission) != FEED_PERMISSION_SIZE ||
                memcmp(permission->giver.b, recipient->public_key.b, KEY_SIZE) != 0 ||
                memcmp(permission->recipient.b, owner->b, KEY_SIZE) != 0) {
                goto invalid_page;
            }
            cursor += FEED_PERMISSION_SIZE;
        }
        permission_offset += recipient->permission_count;
    }

    recipient_page_destroy(out);
    *out = page;
    return 0;

invalid_page:
    recipient_page_destroy(&page);
    return -1;
}
