/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#pragma once

#include "sz_common/codec.h"

#define CONTACT_NAME_MAX_SIZE 64

typedef struct Contact {
    // Assigned from the page header when loaded; never encoded in a contact entry.
    uint64_t page_number;
    Key public_key;
    Perm received_permission;
    HashT issued_contact_permission_hash;

    // Owned, NUL-terminated UTF-8; name_size excludes the terminator.
    char* name;
    uint8_t name_size;
    HashT* issued_feed_permission_hashes;
    uint32_t issued_feed_permission_count;
} Contact;

typedef struct ContactList {
    Contact* contacts;
    size_t size;
} ContactList;

// Lists start zero-initialized and own each contact's name and issued-hash allocation.
void contact_list_destroy(ContactList* list);
// Binary search requires contacts sorted by public key. Results borrow list storage.
const Contact* contact_list_find_by_key(const ContactList* list, const Key* key);
// Literal, case-sensitive UTF-8 substring search. Start after the previous match to iterate.
// Returns an array index, or SIZE_MAX when there is no match.
size_t contact_list_find_by_name(
    const ContactList* list, const char* query, size_t query_size, size_t start
);
