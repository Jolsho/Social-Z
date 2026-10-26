/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#pragma once

#include "sz_common/codec.h"

#define RECIPIENT_PAGE_HEADER_SIZE (16 + HASH_SIZE)

typedef struct FeedRecipient {
    Key public_key; // Receives our posts; gives us the permissions below.
    Perm* permissions;
    uint32_t permission_count;
} FeedRecipient;

typedef struct RecipientPage {
    HashT feed_id;
    uint64_t page_number;
    FeedRecipient* recipients;
    size_t size;
    Perm* permission_storage; // Owned backing array; each recipient points into it.
} RecipientPage;

typedef struct RecipientList {
    RecipientPage* pages; // Owned pages in ascending page-number order; no cross-page merging.
    size_t size;
} RecipientList;

// Lists start zeroed and own every page and its allocations.
void recipient_list_destroy(RecipientList* list);

// Parsed pages own two allocations. Start zeroed; destruction also resets the page.
void recipient_page_destroy(RecipientPage* page);

/* Plaintext V1, kind 7: page_number:u64, recipient_count:u32, feed_id:32.
 * Each record is public_key:32, permission_count:u32, then canonical FEED permissions.
 * Integers are big-endian. Empty pages are valid; each record has at least one permission.
 * Records retain their order. A recipient may continue on another page; parsing does not merge pages.
 * No fixed page-size limit or automatic splitting. The caller provides marshal output storage.
 * Marshaling borrows records and permissions; permission_storage is only used for parsed ownership.
 * These codecs do not encrypt, verify signatures, or decrypt permission bodies.
 */
// Exact encoded size, or zero for invalid records/overflow. Checks FEED kind and giver identity.
size_t recipient_page_size(const RecipientPage* page);

// Insufficient capacity or invalid records leave output bytes and size unchanged.
int marshal_recipient_page(
    uint8_t* out, size_t capacity, size_t* size, const RecipientPage* page
);

// Copy a complete page, checking the expected feed and each permission's giver/owner identities.
// Replace a zeroed or previously parsed page only on success. Borrowed input may then be released.
// Record deduplication, signature checks, and private routing checks belong to invitation acceptance.
// Inputs must not overlap marshal output. Marshal and parse return 0 on success or -1 on error.
int parse_recipient_page(
    RecipientPage* out, const uint8_t* bytes, size_t size,
    const HashT* feed_id, const Key* owner
);
