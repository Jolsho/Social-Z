/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#pragma once

#include "networking/networker.h"
#include "sz_client/client.h"
#include "sz_common/codec.h"
#include "feed/feed.h"

// Stable label: BLAKE3("sz/feed-page" || feed_id:32 bytes || page_number:u64 big-endian).
// Owner scoping is applied separately by the shared blob locator.
void feed_page_label(HashT* label, const HashT* feed_id, uint64_t page_number);

// Start a blob GET and load one encrypted feed page using its data key.
// Derive the label from destination->id and page_number; verify both in the parsed header.
// destination and its identity must stay stable until completion/cancellation.
// Only a verified, parsed page changes the feed; current navigation stays unchanged.
// An explicit miss returns CLIENT_NOT_FOUND through client_parse_response, preserving loaded pages.
// A pending node fetch returns CLIENT_PENDING and also preserves loaded pages; retry later.
int feed_page_get(
    struct Client* cli,
    const Key* owner,
    const Key* key,
    uint64_t page_number,
    Feed* destination,
    ContextID* id
);

// Snapshot and encrypt a page with the logged-in account's data_key, then queue its PUT.
// Derive the label from feed_id and the page number; both inputs are copied before return.
// Completion/failure is reported through client_parse_response, as with blob_put.
int feed_page_put(
    struct Client* cli, const HashT* feed_id, const FeedPage* page, ContextID* id
);

int feed_page_handle_response(
    struct Client* cli, ContextID id, uint8_t* bytes,
    uint64_t size, uint64_t* consumed
);
CleanupResult feed_page_cleanup(struct Client* cli, ContextID id);
