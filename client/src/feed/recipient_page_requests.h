/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#pragma once

#include "feed/recipient_page.h"
#include "feed/feed_directory.h"
#include "networking/networker.h"

// Owner-scoped BLAKE3("sz/recipient-page" || feed_id:32 || page_number:u64 big-endian), no NUL.
void recipient_page_label(HashT* label, const HashT* feed_id, uint64_t page_number);

// Retrieve our encrypted page with data_key; copy feed_id and page number before returning.
// Keep the zeroed or previously parsed destination alive until completion/cancellation.
// Hash, final-tag, feed, page number, and record validation all precede replacement.
// Explicit misses report CLIENT_NOT_FOUND and leave destination unchanged, even for page 0.
// Pending fetches report CLIENT_PENDING and preserve the destination for a later retry.
int recipient_page_get(
    struct Client* cli, const HashT* feed_id, uint64_t page_number,
    RecipientPage* destination, ContextID* id
);

typedef void (*RecipientListCallback)(
    struct Client* cli, ContextID id, int result, void* context
);

// Load a directory entry's inclusive recipient range on one context, advanced by client_poll().
// Copy feed metadata before return. Destination must be zeroed or owned, and stay stable until completion.
// Keep callback context alive; serialize list edits and directory/collection changes until completion.
// Only a complete verified range replaces destination; failed loads preserve the previous list.
// Missing page 0 means empty only for [0, 0]. Every other missing page fails the load.
// Intermediate responses end with CLIENT_PARSE_DONE; ready runs once after the entire operation.
// Immediate errors queue no callback. Cancellation reports CLIENT_ERR; explicit misses CLIENT_NOT_FOUND.
// A pending fetch reports CLIENT_PENDING; it never supplies an empty initial list.
int recipient_list_get(
    struct Client* cli, const FeedDirectoryEntry* feed, RecipientList* destination,
    RecipientListCallback ready, void* context, ContextID* id
);

// Snapshot and encrypt with data_key in one allocation, then queue a signed blob PUT.
// Caller records may change immediately after return. Does not install a page or change directory bounds.
// Completion uses the existing PUT response and optional blob_put_on_complete callback.
// Pool first, heap fallback. Transfers share the existing ciphertext cache and upload size limits.
int recipient_page_put(struct Client* cli, const RecipientPage* page, ContextID* id);

int recipient_page_handle_response(
    struct Client* cli, ContextID id, uint8_t* bytes, uint64_t size, uint64_t* consumed
);
CleanupResult recipient_page_cleanup(struct Client* cli, ContextID id);
int recipient_page_send_next(struct Client* cli, ContextID id);
