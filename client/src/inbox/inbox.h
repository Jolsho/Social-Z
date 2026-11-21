/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#pragma once
#include "sz_common/inbox.h"
#include "sz_client/client.h"

typedef struct InboxPage {
    InboxBlockHeader block;
    InboxRecord* messages; // Owned decoded records, newest first by node admission order.
    size_t size, cap;
    bool has_older; // A hint from this fetch; older blocks may expire before the next request.
} InboxPage;

typedef struct Inbox {
    InboxPage* pages; // Only explicitly loaded pages, ordered by descending block ID.
    size_t size, cap;
    ContextID request;
    struct InboxReplyPass* reply_pass; // Keeps the fetched page stable through reply application.
} Inbox;

// Start zeroed. Views may move when pages grow, refresh, or are removed; retain IDs instead of pointers.
InboxPage* inbox_find_page(Inbox* inbox, uint64_t block_id);
// Move a complete staged page into the collection. Failure preserves both; success empties staging.
int inbox_store_page(Inbox* inbox, InboxPage* page);
// Explicitly unload a page when the inbox has no active fetch or reply pass.
void inbox_remove_page(Inbox* inbox, uint64_t block_id);
void inbox_page_destroy(InboxPage* page);
void inbox_destroy(Inbox* inbox);
