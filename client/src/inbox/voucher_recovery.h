/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#pragma once

#include "feed/feed_post_save.h"

// A sequence of page records. Each record has a feed ID, two u64s, a u16 count, and its digests.
#define VOUCHER_RECOVERY_PAGE_HEADER (HASH_SIZE + 8 + 8 + 2)
#define VOUCHER_RECOVERY_MAX (PERMISSION_BATCH_MAX_COUNT * (VOUCHER_RECOVERY_PAGE_HEADER + HASH_SIZE))

typedef struct VoucherRecoveryPage {
    HashT feed_id;
    uint64_t number, first_post_number; // UINT64_MAX marks a write to an existing page.
    uint16_t count;
    const uint8_t* hashes; // Borrowed from the recovery record.
} VoucherRecoveryPage;

void voucher_recovery_label(HashT* label);
int voucher_recovery_checkpoint(struct Client* cli, FeedPostSave* save);
int parse_voucher_recovery_page(
    const Buffer* journal, size_t* offset, VoucherRecoveryPage* page
);

// Both the record and the referenced pages are read through this handler.
// The callback may move the pooled plaintext buffer by clearing its original descriptor.
typedef void (*VoucherRecoveryRead)(struct Client* cli, Buffer* plaintext, int result, void* context);
int voucher_recovery_read(
    struct Client* cli, const HashT* label, uint32_t max_size,
    VoucherRecoveryRead ready, void* context, ContextID* id
);
CleanupResult voucher_recovery_cleanup(struct Client* cli, ContextID id);
int voucher_recovery_send(struct Client* cli, ContextID id);
int voucher_recovery_response(
    struct Client* cli, ContextID id, uint8_t* bytes, uint64_t size, uint64_t* consumed
);
