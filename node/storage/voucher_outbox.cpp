/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "vouchers.h"
#include "accounts.h"
#include "sz_common/crypto.h"
#include "sz_node/utils/db.h"
#include <endian.h>

static constexpr size_t OUTBOX_LIMIT = 1024; // Entries per local account.
static constexpr size_t OUTBOX_SCAN_LIMIT = 64;
static constexpr size_t OUTBOX_KEY_SIZE = 1 + KEY_SIZE + HASH_SIZE;
static_assert(sizeof(FSOutboxID) == OUTBOX_KEY_SIZE - 1);

// A deferred entry appends an 8-byte big-endian retry time to the original packet.
static constexpr size_t OUTBOX_DEFERRED_SIZE = VOUCHER_SUBMISSION_SIZE + sizeof(uint64_t);

static VoucherBatchStatus store_vouchers(
    LMDB* db, const VoucherBatch& batch, const uint8_t* packet
) {
    // Keys are 'O' || owner || hash(encoded packet). The shorter prefix finds one owner's queue.
    uint8_t key_bytes[OUTBOX_KEY_SIZE] = {'O'};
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

BlobReply handle_voucher_batch(
    LMDB* db, const LocalAccounts& accounts, BufferStore* buffers, const Msg& msg
) {
    const Vec* input = msg.data;
    if (!msg.id || !input || !input->b || input->len > input->cap) {
        return {FS_BLOB_FAILED};
    }

    Vec* reply = grab_buff(buffers, VOUCHER_BATCH_RESPONSE_SIZE);
    if (!reply) {
        return {FS_BLOB_FAILED};
    }

    VoucherBatchStatus status = VOUCHER_BATCH_DENIED;
    Request request{};
    if (input->len >= VOUCHER_BATCH_HEADER_SIZE &&
        parse_request(&request, input->b, VOUCHER_BATCH_HEADER_SIZE) == 0 &&
        request.kind == REQUEST_QUEUE_VOUCHERS &&
        accounts.by_key.contains(request.data.voucher_batch.owner) &&
        verify_voucher_batch_request_signature(input->b, input->len)) {
        status = store_vouchers(db, request.data.voucher_batch, input->b + VOUCHER_BATCH_HEADER_SIZE);
    }

    vec_grow_by(reply, marshal_voucher_batch_response(reply->b, status));
    return {FS_BLOB_REPLY, reply};
}

BlobReply pull_outbox(LMDB* db, BufferStore* buffers, const Msg& msg) {
    if (!msg.id || !msg.data || !msg.data->b ||
        msg.data->len != sizeof(FSOutboxPull) || msg.data->len > msg.data->cap) {
        return {FS_OUTBOX_FAILED};
    }

    FSOutboxPull pull;
    memcpy(&pull, msg.data->b, sizeof(pull));
    if (!pull.limit || pull.limit > FS_OUTBOX_PAGE_CAP) {
        return {FS_OUTBOX_FAILED};
    }

    uint8_t key_bytes[OUTBOX_KEY_SIZE] = {'O'};
    memcpy(key_bytes + 1, &pull.after, sizeof(pull.after));
    MDB_val key{sizeof(key_bytes), key_bytes};
    if (pull.next_owner) {
        key.mv_size = 1;
        if (!key_is_zero(&pull.after.owner)) {
            // Seeking to the successor of the owner prefix skips all of its remaining rows.
            key.mv_size += KEY_SIZE;
            for (size_t i = KEY_SIZE; i > 0; --i) {
                if (++key_bytes[i] != 0) {
                    break;
                }
                if (i == 1) {
                    key_bytes[0] = 'P';
                    key.mv_size = 1;
                }
            }
        }
    }
    MDB_val value;

    MDB_txn* txn;
    if (mdb_txn_begin(db->env_, nullptr, MDB_RDONLY, &txn) != 0) {
        return {FS_OUTBOX_FAILED};
    }

    Vec* reply = grab_buff(buffers, sizeof(FSOutboxPage) + pull.limit * sizeof(FSOutboxEntry));
    MDB_cursor* cursor;
    if (!reply || mdb_cursor_open(txn, db->dbi_, &cursor) != 0) {
        mdb_txn_abort(txn);
        put_buff(buffers, reply);
        return {FS_OUTBOX_FAILED};
    }

    FSOutboxPage page{};
    if (!pull.next_owner) {
        page.next = pull.after;
    }
    vec_grow_by(reply, sizeof(page));
    int result = mdb_cursor_get(cursor, &key, &value, MDB_SET_RANGE);
    // A cursor points to the last scanned key. It may have been removed since the last pull.
    if (!pull.next_owner && result == 0 && key.mv_size == sizeof(key_bytes) &&
        memcmp(key.mv_data, key_bytes, sizeof(key_bytes)) == 0) {
        result = mdb_cursor_get(cursor, &key, &value, MDB_NEXT);
    }

    time_t now = time(nullptr);
    if (now < 0) {
        result = MDB_BAD_TXN;
    }
    Key owner = pull.after.owner;
    if (pull.next_owner && result == 0 && key.mv_size == sizeof(key_bytes) &&
        static_cast<const uint8_t*>(key.mv_data)[0] == 'O') {
        memcpy(owner.b, static_cast<const uint8_t*>(key.mv_data) + 1, KEY_SIZE);
    }

    size_t scanned = 0;
    while (result == 0 && key.mv_size == sizeof(key_bytes) &&
           static_cast<const uint8_t*>(key.mv_data)[0] == 'O' &&
           memcmp(static_cast<const uint8_t*>(key.mv_data) + 1, owner.b, KEY_SIZE) == 0) {
        if (page.count == pull.limit || scanned == OUTBOX_SCAN_LIMIT) {
            page.more = 1;
            break;
        }
        if (value.mv_size != VOUCHER_SUBMISSION_SIZE && value.mv_size != OUTBOX_DEFERRED_SIZE) {
            result = MDB_CORRUPTED;
            break;
        }

        FSOutboxEntry entry;
        memcpy(&entry.id, static_cast<const uint8_t*>(key.mv_data) + 1, sizeof(entry.id));
        page.next = entry.id;
        ++scanned;

        const auto* stored = static_cast<const uint8_t*>(value.mv_data);
        uint64_t retry_at = 0;
        if (value.mv_size == OUTBOX_DEFERRED_SIZE) {
            memcpy(&retry_at, stored + VOUCHER_SUBMISSION_SIZE, sizeof(retry_at));
        }
        if (be64toh(retry_at) <= static_cast<uint64_t>(now)) {
            memcpy(entry.packet, stored, sizeof(entry.packet));
            vec_write(reply, &entry, sizeof(entry));
            ++page.count;
        }
        result = mdb_cursor_get(cursor, &key, &value, MDB_NEXT);
    }

    mdb_cursor_close(cursor);
    mdb_txn_abort(txn);
    if (result != 0 && result != MDB_NOTFOUND) {
        put_buff(buffers, reply);
        return {FS_OUTBOX_FAILED};
    }

    memcpy(reply->b, &page, sizeof(page));
    return {FS_OUTBOX_REPLY, reply};
}

BlobReply update_outbox(LMDB* db, const Msg& msg) {
    if (!msg.id || !msg.data || !msg.data->b ||
        msg.data->len != sizeof(FSOutboxUpdate) || msg.data->len > msg.data->cap) {
        return {FS_OUTBOX_FAILED};
    }

    FSOutboxUpdate update;
    memcpy(&update, msg.data->b, sizeof(update));
    uint8_t key_bytes[OUTBOX_KEY_SIZE] = {'O'};
    memcpy(key_bytes + 1, &update.id, sizeof(update.id));

    MDB_txn* txn;
    if (mdb_txn_begin(db->env_, nullptr, 0, &txn) != 0) {
        return {FS_OUTBOX_FAILED};
    }

    MDB_val key{sizeof(key_bytes), key_bytes};
    MDB_val value;
    int result = mdb_get(txn, db->dbi_, &key, &value);
    if (result == 0 && update.retry_at == 0) {
        result = mdb_del(txn, db->dbi_, &key, nullptr);
    } else if (result == 0 &&
               (value.mv_size == VOUCHER_SUBMISSION_SIZE || value.mv_size == OUTBOX_DEFERRED_SIZE)) {
        uint8_t stored[OUTBOX_DEFERRED_SIZE];
        uint64_t retry_at = htobe64(update.retry_at);
        memcpy(stored, value.mv_data, VOUCHER_SUBMISSION_SIZE);
        memcpy(stored + VOUCHER_SUBMISSION_SIZE, &retry_at, sizeof(retry_at));
        value = {sizeof(stored), stored};
        result = mdb_put(txn, db->dbi_, &key, &value, 0);
    } else if (result == 0) {
        result = MDB_CORRUPTED;
    }

    if (result == 0) {
        result = mdb_txn_commit(txn);
    } else {
        mdb_txn_abort(txn);
    }
    return {result == 0 || result == MDB_NOTFOUND ? FS_OUTBOX_REPLY : FS_OUTBOX_FAILED};
}
