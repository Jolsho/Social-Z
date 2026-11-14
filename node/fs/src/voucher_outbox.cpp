/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "manager.h"

static constexpr size_t OUTBOX_LIMIT = 1024; // Entries per local account.

static VoucherBatchStatus store_vouchers(
    LMDB* db, const VoucherBatch& batch, const uint8_t* packet
) {
    // Keys are 'O' || owner || hash(encoded packet). The shorter prefix finds one owner's queue.
    uint8_t key_bytes[1 + KEY_SIZE + HASH_SIZE] = {'O'};
    memcpy(key_bytes + 1, batch.owner.b, KEY_SIZE);
    constexpr size_t owner_size = 1 + KEY_SIZE;

    MDB_txn* txn;
    if (mdb_txn_begin(db->env_, nullptr, 0, &txn) != 0) {
        return VOUCHER_BATCH_DENIED;
    }

    size_t queued = 0;
    MDB_cursor* cursor;
    int result = mdb_cursor_open(txn, db->dbi_, &cursor);
    if (result == 0) {
        MDB_val key{owner_size, key_bytes};
        MDB_val value;
        result = mdb_cursor_get(cursor, &key, &value, MDB_SET_RANGE);
        while (result == 0 && key.mv_size == sizeof(key_bytes) &&
               memcmp(key.mv_data, key_bytes, owner_size) == 0) {
            ++queued;
            result = mdb_cursor_get(cursor, &key, &value, MDB_NEXT);
        }
        mdb_cursor_close(cursor);
    }
    if (result == MDB_NOTFOUND) {
        result = 0;
    }

    for (uint32_t i = 0; i < batch.count && result == 0; ++i, packet += VOUCHER_SUBMISSION_SIZE) {
        Hasher hasher = new_hasher();
        hash_update(&hasher, packet, VOUCHER_SUBMISSION_SIZE);
        HashT hash = hash_finalize(&hasher);
        memcpy(key_bytes + owner_size, hash.b, HASH_SIZE);

        result = exists(db, key_bytes, sizeof(key_bytes), txn);
        if (result == MDB_NOTFOUND) {
            if (queued >= OUTBOX_LIMIT) {
                mdb_txn_abort(txn);
                return VOUCHER_BATCH_OUTBOX_FULL;
            }
            result = put(db, key_bytes, sizeof(key_bytes), packet, VOUCHER_SUBMISSION_SIZE, txn);
            ++queued;
        }
    }

    if (result == 0) {
        result = mdb_txn_commit(txn);
    } else {
        mdb_txn_abort(txn);
    }
    if (result == 0) {
        return VOUCHER_BATCH_QUEUED;
    }
    return result == MDB_MAP_FULL ? VOUCHER_BATCH_OUTBOX_FULL : VOUCHER_BATCH_DENIED;
}

BlobReply FS::handle_voucher_batch(const Msg& msg) {
    const Vec* input = msg.data;
    if (!msg.id || !input || !input->b || input->len > input->cap) {
        return {FS_BLOB_FAILED};
    }

    Vec* reply = grab_buff(buffers_, VOUCHER_BATCH_RESPONSE_SIZE);
    if (!reply) {
        return {FS_BLOB_FAILED};
    }

    VoucherBatchStatus status = VOUCHER_BATCH_DENIED;
    Request request{};
    if (input->len >= VOUCHER_BATCH_HEADER_SIZE &&
        parse_request(&request, input->b, VOUCHER_BATCH_HEADER_SIZE) == 0 &&
        request.kind == REQUEST_QUEUE_VOUCHERS &&
        locals_.by_key.contains(request.data.voucher_batch.owner) &&
        verify_voucher_batch_request_signature(input->b, input->len)) {
        status = store_vouchers(db_, request.data.voucher_batch, input->b + VOUCHER_BATCH_HEADER_SIZE);
    }

    vec_grow_by(reply, marshal_voucher_batch_response(reply->b, status));
    return {FS_BLOB_REPLY, reply};
}
