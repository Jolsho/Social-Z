/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#pragma once

#include "feed/feed_post_save.h"

struct VoucherPagePass;
typedef void (*VoucherPagePassCallback)(
    struct Client* cli, struct VoucherPagePass* pass, int result, void* context
);

typedef struct VoucherPagePass {
    uint64_t block_id; // Zero when the pull returned no block.
    bool has_older;

    ContextID request; // Recovery, pull, or acknowledgement. Feed saves own a separate request.
    FeedPostSave save;
    Buffer journal; // Pooled page locations and digests for the active batch.
    uint64_t before_block_id;
    uint32_t byte_limit;
    struct VoucherPost* prepared; // Metadata sorted by destination, then voucher page order.
    uint8_t* post_bytes; // Sorting moves metadata without moving the packed keys.
    const uint8_t** posts; // Views borrowed by the current save across retries.
    size_t next, post_count;
    HashT* saved_hashes; // Retained until the acknowledgement succeeds.
    uint32_t saved_count;
    int page_result;
    bool recovering, clear_pending, stopped, canceled, closing;
    VoucherPagePassCallback ready;
    void* context;
} VoucherPagePass;

// Start zeroed and keep the pass at a stable address. Drive requests with client_poll().
// Serialize voucher page edits, permission edits, and feed writes through any staged save retry.
// Reconcile an interrupted batch before pulling a new one.
// Prepare and group vouchers by feed, then save each changed page once in feed order.
// Invalid vouchers stay queued while the pass continues. A failed page save stops the pass,
// retains staging for retry, and acknowledges any earlier saves.
// The callback reports the pull/ACK error, or the page result after a successful ACK.
// A page result is DONE, or a preparation/save error when some vouchers remain queued.
// A pull with no matching block reports NOT_FOUND. Immediate start/retry failures queue no callback.
int voucher_page_pass_start(
    struct Client* cli, VoucherPagePass* pass, uint64_t before_block_id, uint32_t byte_limit,
    VoucherPagePassCallback ready, void* context
);

// Retry unacknowledged hashes first, without any feed writes. Otherwise retry the staged
// page and acknowledge its confirmed vouchers. A new pass can then pull remaining vouchers.
int voucher_page_pass_retry(struct Client* cli, VoucherPagePass* pass);
// Cancel through the pass to stop further requests. Retained work can still be retried.
int voucher_page_pass_cancel(struct Client* cli, VoucherPagePass* pass);

// Destroy on the same client after the callback, before destroying the client.
// Client shutdown cancels an active pass and releases its retained work before the callback.
void voucher_page_pass_destroy(struct Client* cli, VoucherPagePass* pass);
