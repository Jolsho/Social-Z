/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#pragma once

#include "contacts/contacts.h"
#include "networking/networker.h"
#include "blob/blob_put.h"

// Owner-scoped label: BLAKE3("sz/contact-page" || page_number:u64 big-endian).
void contact_page_label(HashT* label, uint64_t page_number);

// Fetch the logged-in owner's page and decrypt it with data_key.
// Append verified contacts to destination; duplicate keys fail rather than replacing contacts.
// Keep destination stable until completion/cancellation. Failure leaves it unchanged.
// Missing pages report CLIENT_NOT_FOUND; callers decide whether absence is expected.
// Pending fetches report CLIENT_PENDING without changing the destination list.
int contact_page_get(
    struct Client* cli, uint64_t page_number, ContactList* destination, ContextID* id
);

// Snapshot the selected page, encrypt with data_key, and queue a signed blob PUT.
// Caller may change the list after return. Uses the existing blob PUT acknowledgement/parser.
// Optional replacement substitutes one entry in the snapshot; NULL saves the page as it is.
// The uploader owns the snapshot until completion or cancellation; live contacts are not modified.
int contact_page_put(
    struct Client* cli, uint64_t page_number, const ContactList* contacts,
    const Contact* replacement, ContextID* id
);

// Save a separate draft; existing contacts retain their page, new contacts use the current page.
// Draft edits must not modify name/hash storage borrowed from the live contact.
// Copy the draft before returning and install it only after the node acknowledges its page PUT.
// Failure/cancellation leaves the live contact unchanged. Immediate errors queue no callback.
// The caller may release draft storage after return; ready may be NULL.
// Serialize saves and other edits of the same page, and all list membership changes, until ready.
// Adding can move the contact array before completion; borrowed Contact pointers become invalid.
int contact_save(
    struct Client* cli, const Contact* draft,
    BlobPutCallback ready, void* context, ContextID* id
);

int contact_page_handle_response(
    struct Client* cli, ContextID id, uint8_t* bytes,
    uint64_t size, uint64_t* consumed
);
CleanupResult contact_page_cleanup(struct Client* cli, ContextID id);
