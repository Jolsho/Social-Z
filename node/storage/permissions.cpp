/*
 * Copyright (c) 2026 Jolsho
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "permissions.h"
#include "accounts.h"
#include "sz_node/utils/db.h"

std::array<uint8_t, 1 + HASH_SIZE> permission_registry_key(const Key& owner, const HashT& hash) {
    Hasher hasher = new_hasher();
    hash_update(&hasher, owner.b, KEY_SIZE);
    hash_update(&hasher, hash.b, HASH_SIZE);
    HashT scoped = hash_finalize(&hasher);

    // Prefix separates this registry from the older 32-byte FS keys.
    std::array<uint8_t, 1 + HASH_SIZE> key{'P'};
    memcpy(key.data() + 1, scoped.b, HASH_SIZE);
    return key;
}

BlobReply handle_permission_batch(
    BlobStore& blobs, LMDB* db, const LocalAccounts& accounts, BufferStore* buffers, const Msg& msg
) {
    const Vec* input = msg.data;
    if (!msg.id || !input || !input->b || input->len > input->cap ||
        input->len < HASH_BATCH_REQUEST_BASE_SIZE || input->len > PERMISSION_BATCH_MAX_SIZE ||
        input->b[2] != 0) {
        return {FS_BLOB_FAILED};
    }

    auto kind = static_cast<RequestKind>(input->b[3]);
    if (kind != REQUEST_NEW_PERMISSIONS && kind != REQUEST_REVOKE_PERMISSIONS) {
        return {FS_BLOB_FAILED};
    }

    HashT hashes[PERMISSION_BATCH_MAX_COUNT];
    Request request{};
    request.data.hash_batch.hashes = hashes;
    request.data.hash_batch.capacity = PERMISSION_BATCH_MAX_COUNT;

    // Reserve the reply before applying any mutation.
    Vec* reply = grab_buff(buffers, HASH_BATCH_RESPONSE_SIZE);
    if (!reply) {
        return {FS_BLOB_FAILED};
    }

    HashBatchStatus status = HASH_BATCH_REJECTED;
    const HashBatch& batch = request.data.hash_batch;
    MDB_txn* txn;
    if (parse_request(&request, input->b, input->len) == 0 && batch.count &&
        accounts.by_key.contains(batch.owner) && valid_hash_batch_request(&request) &&
        mdb_txn_begin(db->env_, nullptr, 0, &txn) == 0) {
        int result = 0;
        for (uint32_t i = 0; i < batch.count && result == 0; ++i) {
            auto key = permission_registry_key(batch.owner, hashes[i]);
            if (kind == REQUEST_NEW_PERMISSIONS) {
                result = put(db, key.data(), key.size(), key.data(), 0, txn);
            } else {
                result = del(db, key.data(), key.size(), txn);
                if (result == MDB_NOTFOUND) {
                    result = 0;
                }
            }
        }
        if (result != 0) {
            mdb_txn_abort(txn);
        } else if (mdb_txn_commit(txn) == 0) {
            status = HASH_BATCH_APPLIED;
            if (kind == REQUEST_REVOKE_PERMISSIONS) {
                mark_revoked_voucher_writes(blobs, db, batch.owner);
            }
        }
    }

    vec_grow_by(reply, marshal_hash_batch_response(reply->b, kind, status));
    return {FS_BLOB_REPLY, reply};
}
