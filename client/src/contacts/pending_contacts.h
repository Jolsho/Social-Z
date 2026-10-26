/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#pragma once

#include "blob/blob_put.h"
#include "contacts/contacts.h"

#define PENDING_CONTACTS_HEADER_SIZE 8

typedef struct PendingContacts {
    Perm* permissions; // Owned outgoing CONTACT permissions, one per peer.
    size_t size;
    ContextID request; // One pending-list PUT at a time; zero while idle.
    BlobPutCallback ready;
    void* context;
} PendingContacts;

// Fixed owner-scoped label: BLAKE3("sz/pending-contacts"), excluding NUL.
void pending_contacts_label(HashT* label);
Perm* pending_contact_find(PendingContacts* pending, const Key* peer);

// Drop records whose exact permission hash is already retained by a completed contact.
void pending_contacts_prune(PendingContacts* pending, ContactList* contacts);

// V1, kind 6: count:u32, then count canonical CONTACT permissions (138 bytes each).
// Parse an inactive list, copying input; reject wrong owners, kinds, duplicates, or trailing bytes.
// Outputs remain unchanged on error. Free the owned permissions array when destroying the list.
int marshal_pending_contacts(Buffer* out, const PendingContacts* pending);
int parse_pending_contacts(
    PendingContacts* out, const uint8_t* bytes, size_t size, const Key* owner
);

// Save the in-memory pending list under data_key, using the existing signed blob uploader.
// Copies bytes before return. Immediate failure queues no callback; otherwise ready reports the PUT result.
// The request field serializes writes, not network buffer ownership; normal return-buffer rules apply.
int pending_contacts_put(
    struct Client* cli, BlobPutCallback ready, void* context, ContextID* id
);
