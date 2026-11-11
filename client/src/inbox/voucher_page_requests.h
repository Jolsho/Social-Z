/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#pragma once
#include "inbox/voucher_pages.h"
#include "networking/networker.h"

typedef void (*VoucherPageCallback)(
    struct Client* cli, ContextID id, const VoucherPage* page, int result, void* context
);

// Signed fetch of one ready-voucher block into cli->voucher_inbox.
// Zero selects newest; otherwise newest ID below it. The node includes only durably stored deliveries.
// byte_limit includes the block header. Message-inbox fetching/read-state updates remain independent.
// A block contains only complete 732-byte VoucherSubmission packets; no message kind or read byte.
// Decode into one exactly sized array, then install only on full completion; failures preserve cached pages.
// ready reports DONE with a borrowed page, NOT_FOUND/DENIED with NULL, or ERR for failure/cancellation.
// Immediate errors queue no callback. Serialize voucher-page edits until ready; cancel via the returned ID.
// Client authorization checks, key unwrapping, feed writes, and acknowledgement follow the pull.
int voucher_inbox_get_page(
    struct Client* cli, uint64_t before_block_id, uint32_t byte_limit,
    VoucherPageCallback ready, void* context, ContextID* id
);

typedef void (*VoucherAckCallback)(
    struct Client* cli, ContextID id, int result, void* context
);

// Acknowledge hash_voucher() IDs after their feed entries have been saved successfully.
// Copies hashes; caller input can be released on return. Shares the voucher fetch's edit lock.
// Node APPLIED removes matching vouchers from every loaded page; failures preserve them for retry.
// Missing/expired remote IDs are successful no-ops. Packages and transfers are unaffected.
// ready reports DONE/DENIED/ERR once, including cancellation. Immediate errors queue no callback.
// Retry the same IDs after failure, locating fresh page views if needed; cancel via returned ID.
int voucher_inbox_acknowledge(
    struct Client* cli, const HashT* hashes, uint32_t count,
    VoucherAckCallback ready, void* context, ContextID* id
);

int voucher_ack_handle_response(
    struct Client* cli, ContextID id, uint8_t* bytes, uint64_t size, uint64_t* consumed
);
CleanupResult voucher_ack_cleanup(struct Client* cli, ContextID id);

int voucher_page_handle_response(
    struct Client* cli, ContextID id, uint8_t* bytes, uint64_t size, uint64_t* consumed
);
CleanupResult voucher_page_cleanup(struct Client* cli, ContextID id);
