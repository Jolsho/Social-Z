/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#undef malloc
#include "feed/recipient_page.h"
#include <assert.h>
#include <stdlib.h>

static int allocations_left = -1;
static const Key owner = {{9}};
static const HashT feed_id = {{7}};

void* recipient_test_malloc(size_t size) {
    if (allocations_left == 0) {
        return NULL;
    }
    if (allocations_left > 0) {
        allocations_left--;
    }
    return malloc(size);
}

static Perm make_feed_permission(uint8_t peer, uint8_t nonce) {
    Perm permission = {
        .giver = {{peer}}, .recipient = owner, .kind = PERMISSION_FEED,
        .nonce = {{nonce}}, .signature = {{0x55}},
    };
    memset(permission.data, nonce, sizeof(permission.data));
    return permission;
}

static void page_round_trip(void) {
    Perm permissions[] = {
        make_feed_permission(3, 1), make_feed_permission(3, 2), make_feed_permission(2, 3),
    };
    FeedRecipient recipients[] = {
        {.public_key = {{3}}, .permissions = permissions, .permission_count = 2},
        {.public_key = {{2}}, .permissions = permissions + 2, .permission_count = 1},
    };
    RecipientPage source = {
        .feed_id = feed_id, .page_number = UINT64_C(0x0102030405060708),
        .recipients = recipients, .size = 2,
    };
    uint8_t bytes[1200], expected[1047] = {0, 1, 0, 7};
    size_t size;
    assert(marshal_recipient_page(bytes, sizeof(bytes), &size, &source) == 0);

    // Independent page framing: header, first recipient and two permissions, then the second.
    const uint8_t page_number[] = {1, 2, 3, 4, 5, 6, 7, 8};
    memcpy(expected + 4, page_number, sizeof(page_number));
    expected[15] = 2;
    expected[16] = 7;
    expected[48] = 3;
    expected[83] = 2;
    assert(marshal_perm(expected + 84, &permissions[0]) == FEED_PERMISSION_SIZE);
    assert(marshal_perm(expected + 393, &permissions[1]) == FEED_PERMISSION_SIZE);
    expected[702] = 2;
    expected[737] = 1;
    assert(marshal_perm(expected + 738, &permissions[2]) == FEED_PERMISSION_SIZE);
    assert(size == sizeof(expected) && recipient_page_size(&source) == size);
    assert(memcmp(bytes, expected, size) == 0);

    RecipientPage parsed = {0};
    allocations_left = 2;
    assert(parse_recipient_page(&parsed, bytes, size, &feed_id, &owner) == 0);
    assert(allocations_left == 0); // Exactly two allocations, regardless of recipient count.
    allocations_left = -1;
    memset(bytes, 0, sizeof(bytes));
    assert(parsed.size == 2 && parsed.page_number == source.page_number);
    assert(memcmp(parsed.feed_id.b, feed_id.b, HASH_SIZE) == 0);
    assert(parsed.recipients[0].public_key.b[0] == 3); // Stored order is preserved.
    assert(parsed.recipients[0].permissions == parsed.permission_storage);
    assert(parsed.recipients[1].permissions == parsed.permission_storage + 2);
    assert(parsed.recipients[0].permission_count == 2 && parsed.recipients[1].permission_count == 1);
    assert(marshal_recipient_page(bytes, sizeof(bytes), &size, &parsed) == 0);
    assert(memcmp(bytes, expected, size) == 0);

    // The same peer may continue on another page; neither parse merges or edits the first page.
    source.page_number++;
    source.size = 1;
    recipients[0].permissions = permissions + 1;
    recipients[0].permission_count = 1;
    RecipientPage continuation = {0};
    assert(marshal_recipient_page(bytes, sizeof(bytes), &size, &source) == 0);
    assert(parse_recipient_page(&continuation, bytes, size, &feed_id, &owner) == 0);
    assert(continuation.page_number == source.page_number && parsed.size == 2);
    assert(continuation.recipients[0].public_key.b[0] == parsed.recipients[0].public_key.b[0]);
    recipient_page_destroy(&continuation);

    source.size = 0;
    source.page_number = UINT64_MAX;
    assert(marshal_recipient_page(bytes, sizeof(bytes), &size, &source) == 0);
    assert(size == RECIPIENT_PAGE_HEADER_SIZE);
    assert(parse_recipient_page(&parsed, bytes, size, &feed_id, &owner) == 0);
    assert(!parsed.size && !parsed.recipients && !parsed.permission_storage);
    assert(parsed.page_number == UINT64_MAX);
    recipient_page_destroy(&parsed);
}

static void rejected_page(RecipientPage* page, const uint8_t* bytes, size_t size) {
    RecipientPage saved = *page;
    HashT permission_hash = hash_perm(&page->permission_storage[0]);
    assert(parse_recipient_page(page, bytes, size, &feed_id, &owner) == -1);
    assert(page->recipients == saved.recipients && page->permission_storage == saved.permission_storage);
    assert(page->size == saved.size && page->page_number == saved.page_number);
    HashT after = hash_perm(&page->permission_storage[0]);
    assert(memcmp(after.b, permission_hash.b, HASH_SIZE) == 0);
}

static void malformed_pages(void) {
    Perm permissions[] = {make_feed_permission(3, 1), make_feed_permission(2, 2)};
    FeedRecipient recipients[] = {
        {.public_key = {{3}}, .permissions = permissions, .permission_count = 1},
        {.public_key = {{2}}, .permissions = permissions + 1, .permission_count = 1},
    };
    RecipientPage source = {.feed_id = feed_id, .recipients = recipients, .size = 2};
    RecipientPage parsed = {0};
    uint8_t bytes[1024];
    size_t size;
    assert(marshal_recipient_page(bytes, sizeof(bytes), &size, &source) == 0);
    assert(parse_recipient_page(&parsed, bytes, size, &feed_id, &owner) == 0);

    for (size_t length = 0; length < size; length++) {
        rejected_page(&parsed, bytes, length);
    }
    rejected_page(&parsed, bytes, size + 1);
    rejected_page(&parsed, NULL, size);

    // Header version/kind/count/feed, entry count, then giver/owner/kind in both permissions.
    const size_t corrupt[] = {1, 3, 15, 16, 83, 84, 116, 149, 429, 461, 494};
    for (size_t i = 0; i < sizeof(corrupt) / sizeof(corrupt[0]); i++) {
        bytes[corrupt[i]] ^= 1;
        rejected_page(&parsed, bytes, size);
        bytes[corrupt[i]] ^= 1;
    }
    bytes[149] = PERMISSION_CONTACT;
    rejected_page(&parsed, bytes, size);
    bytes[149] = PERMISSION_FEED;
    memset(bytes + 80, 0xff, 4); // Declared permission count exceeds remaining bytes.
    rejected_page(&parsed, bytes, size);
    assert(marshal_recipient_page(bytes, sizeof(bytes), &size, &source) == 0);

    for (int available = 0; available < 2; available++) {
        allocations_left = available;
        rejected_page(&parsed, bytes, size);
    }
    allocations_left = -1;

    // Marshal validation must finish before writing any bytes, including the page header.
    memset(bytes, 0xa5, sizeof(bytes));
    size_t unchanged = 999;
    assert(marshal_recipient_page(bytes, size - 1, &unchanged, &source) == -1);
    permissions[1].kind = PERMISSION_CONTACT;
    assert(marshal_recipient_page(bytes, sizeof(bytes), &unchanged, &source) == -1);
    permissions[1].kind = PERMISSION_FEED;
    permissions[1].giver.b[0] ^= 1;
    assert(marshal_recipient_page(bytes, sizeof(bytes), &unchanged, &source) == -1);
    permissions[1].giver.b[0] ^= 1;
    recipients[1].permission_count = 0;
    assert(marshal_recipient_page(bytes, sizeof(bytes), &unchanged, &source) == -1);
    assert(unchanged == 999);
    for (size_t i = 0; i < sizeof(bytes); i++) {
        assert(bytes[i] == 0xa5);
    }

    recipient_page_destroy(&parsed);
}

static void large_permission_list(void) {
    Perm* permissions = malloc(300 * sizeof(Perm));
    assert(permissions);
    for (size_t i = 0; i < 300; i++) {
        permissions[i] = make_feed_permission(3, (uint8_t)i);
    }
    FeedRecipient recipient = {.public_key = {{3}}, .permissions = permissions, .permission_count = 300};
    RecipientPage source = {.feed_id = feed_id, .recipients = &recipient, .size = 1};
    size_t size = recipient_page_size(&source), written;
    assert(size > 64 * 1024);
    uint8_t* bytes = malloc(size);
    assert(bytes && marshal_recipient_page(bytes, size, &written, &source) == 0 && written == size);

    RecipientPage parsed = {0};
    assert(parse_recipient_page(&parsed, bytes, size, &feed_id, &owner) == 0);
    assert(parsed.size == 1 && parsed.recipients[0].permission_count == 300);
    assert(parsed.permission_storage[299].nonce.b[0] == (uint8_t)299);
    recipient_page_destroy(&parsed);
    free(bytes);
    free(permissions);
}

int main(void) {
    page_round_trip();
    malformed_pages();
    large_permission_list();
    return 0;
}
