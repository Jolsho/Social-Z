/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#pragma once

#include "feed/recipient_page.h"
#include "networking/networker.h"

// Owner-scoped BLAKE3("sz/recipient-page" || feed_id:32 || page_number:u64 big-endian), no NUL.
void recipient_page_label(HashT* label, const HashT* feed_id, uint64_t page_number);

// Retrieve our encrypted page with data_key; copy feed_id and page number before returning.
// Keep the zeroed or previously parsed destination alive until completion/cancellation.
// Hash, final-tag, feed, page number, and record validation all precede replacement.
// Explicit misses report CLIENT_NOT_FOUND and leave destination unchanged, even for page 0.
int recipient_page_get(
    struct Client* cli, const HashT* feed_id, uint64_t page_number,
    RecipientPage* destination, ContextID* id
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
