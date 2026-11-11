/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#pragma once
#include "sz_common/inbox.h"
#include "sz_common/requests/voucher_batch.h"
#include "sz_client/client.h"

typedef struct VoucherPage {
    InboxBlockHeader block;
    VoucherSubmission* vouchers; // Owned, newest first; no read/unread or processing flags.
    size_t size;
    bool has_older;
} VoucherPage;

typedef struct VoucherInbox {
    VoucherPage* pages; // Only explicitly loaded pages, sorted by descending block ID.
    size_t size, cap;
    ContextID request; // Serialize voucher pulls/acknowledgements, independently of the message inbox.
} VoucherInbox;

// Start zeroed. Views may move after page loads, refreshes, or removal; retain IDs instead of pointers.
VoucherPage* voucher_inbox_find_page(VoucherInbox* inbox, uint64_t block_id);
// Move complete, independently owned staging into the collection; preserve both on allocation failure.
int voucher_inbox_store_page(VoucherInbox* inbox, VoucherPage* page);
// Only when no voucher request is active; removal does not change the remote queue or message inbox.
void voucher_inbox_remove_page(VoucherInbox* inbox, uint64_t block_id);
void voucher_page_destroy(VoucherPage* page);
void voucher_inbox_destroy(VoucherInbox* inbox);
