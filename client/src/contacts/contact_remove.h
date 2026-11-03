/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#pragma once

#include "feed/recipient_page.h"
#include "sz_client/client.h"

typedef enum ContactRemovePhase {
    CONTACT_REMOVE_IDLE,
    CONTACT_REMOVE_ROOT,
    CONTACT_REMOVE_PERMISSIONS,
    CONTACT_REMOVE_LOAD,
    CONTACT_REMOVE_SCAN,
    CONTACT_REMOVE_SAVE_RECIPIENT,
    CONTACT_REMOVE_SAVE_CONTACT,
} ContactRemovePhase;

struct ContactRemoval;
typedef void (*ContactRemoveCallback)(
    struct Client* cli, struct ContactRemoval* removal, int result, void* context
);

typedef struct ContactRemoval {
    Key public_key;
    ContextID request; // Current request; cancel it through client_cancel_request().
    ContactRemovePhase phase;
    uint32_t revoked_count, batch_count;
    size_t feed_index, page_index;
    RecipientList recipients; // Own one feed's staging until its changed pages are acknowledged.
    ContactRemoveCallback ready;
    void* context;
} ContactRemoval;

// Revoke our CONTACT hash, then our issued FEED hashes, before cleaning every feed's recipient range.
// Reload each range, remove this peer, and upload only changed pages; empty pages retain their labels.
// Install a cleaned range after its page writes succeed. Save/delete the contact entry last.
// Start with zeroed caller-owned state, and keep it stable until ready; no input key is retained.
// Serialize publication, feed/directory edits, and contact/recipient changes until ready.
// CLIENT_OK queues work. ready reports CLIENT_PARSE_DONE only after every required acknowledgement.
// Failure/cancellation keeps the contact and its revocation hashes; earlier acknowledged changes remain.
// Retry by calling contact_remove again; revocations are idempotent and ranges are reloaded.
// Immediate errors queue no callback. An absent contact returns CLIENT_NOT_FOUND.
int contact_remove(
    struct Client* cli, ContactRemoval* removal, const Key* public_key,
    ContactRemoveCallback ready, void* context
);
