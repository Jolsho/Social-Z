/*
 * Copyright (c) 2026 Jolsho
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#pragma once

#include "blob_store.h"

struct LMDB;

using VoucherQueueKey = std::array<uint8_t, 1 + KEY_SIZE + HASH_SIZE>;

inline VoucherQueueKey voucher_queue_key(uint8_t kind, const Key& recipient, const HashT& hash) {
    VoucherQueueKey key{kind};
    memcpy(key.data() + 1, recipient.b, KEY_SIZE);
    memcpy(key.data() + 1 + KEY_SIZE, hash.b, HASH_SIZE);
    return key;
}

BlobReply handle_voucher_batch(
    LMDB* db, const LocalAccounts& accounts, BufferStore* buffers, const Msg& msg);
BlobReply pull_outbox(LMDB* db, BufferStore* buffers, const Msg& msg);
BlobReply update_outbox(LMDB* db, const Msg& msg);
BlobReply admit_voucher_offer(
    LMDB* db, const LocalAccounts& accounts, uint64_t max_blob_size,
    BufferStore* buffers, const Msg& msg);
int load_admitted_voucher(LMDB* db, const FSVoucherID& id, Voucher& voucher);
int mark_voucher_ready(LMDB* db, const FSVoucherID& id, const Voucher& voucher);
int number_existing_ready_vouchers(LMDB* db);
BlobReply get_ready_vouchers(LMDB* db, const LocalAccounts& accounts, BufferStore* buffers, const Msg& msg);
BlobReply ack_ready_vouchers(LMDB* db, const LocalAccounts& accounts, BufferStore* buffers, const Msg& msg);
