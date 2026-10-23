/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#pragma once

#include "contacts/contacts.h"
#include "networking/networker.h"

// Owner-scoped label: BLAKE3("sz/contact-page" || page_number:u64 big-endian).
void contact_page_label(HashT* label, uint64_t page_number);

// Fetch the logged-in owner's page and decrypt it with data_key.
// Append verified contacts to destination; duplicate keys fail rather than replacing contacts.
// Keep destination stable until completion/cancellation. Failure leaves it unchanged.
// Missing pages report CLIENT_NOT_FOUND; callers decide whether absence is expected.
int contact_page_get(
    struct Client* cli, uint64_t page_number, ContactList* destination, ContextID* id
);

// Snapshot the selected page, encrypt with data_key, and queue a signed blob PUT.
// Caller may change the list after return. Uses the existing blob PUT acknowledgement/parser.
// The uploader owns the snapshot until completion or cancellation; live contacts are not modified.
int contact_page_put(
    struct Client* cli, uint64_t page_number, const ContactList* contacts, ContextID* id
);

int contact_page_handle_response(
    struct Client* cli, ContextID id, uint8_t* bytes,
    uint64_t size, uint64_t* consumed
);
CleanupResult contact_page_cleanup(struct Client* cli, ContextID id);
