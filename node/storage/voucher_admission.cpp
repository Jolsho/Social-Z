/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "vouchers.h"
#include "accounts.h"
#include "permissions.h"
#include "sz_node/utils/db.h"
#include "sz_common/crypto.h"

static constexpr size_t INCOMING_VOUCHER_LIMIT = 1024;

static VoucherOfferStatus save_voucher_offer(
    LMDB* db, const VoucherSubmission& offer, const HashT& packet_hash, const uint8_t* input
) {
    const Voucher& voucher = offer.voucher;
    HashT contact = hash_perm(&offer.contact);
    HashT feed = hash_perm(&offer.feed);
    HashT signed_voucher = hash_voucher(&voucher);
    if (!hash_is_equal(&offer.feed.contact_hash, &contact) ||
        !hash_is_equal(&voucher.permission_hash, &feed) ||
        !valid_signature(&voucher.recipient, &offer.contact.signature, &contact) ||
        !valid_signature(&voucher.recipient, &offer.feed.signature, &feed) ||
        !valid_signature(&voucher.sender, &voucher.signature, &signed_voucher)) {
        return VOUCHER_OFFER_DENIED;
    }

    MDB_txn* txn;
    if (mdb_txn_begin(db->env_, nullptr, 0, &txn) != 0) {
        return VOUCHER_OFFER_RETRY;
    }

    // Check current permissions in the same transaction that saves the offer.
    auto contact_key = permission_registry_key(voucher.recipient, contact);
    auto feed_key = permission_registry_key(voucher.recipient, feed);
    int result = exists(db, contact_key.data(), contact_key.size(), txn);
    if (result == 0) {
        result = exists(db, feed_key.data(), feed_key.size(), txn);
    }
    if (result != 0) {
        mdb_txn_abort(txn);
        return result == MDB_NOTFOUND ? VOUCHER_OFFER_DENIED : VOUCHER_OFFER_RETRY;
    }

    // Incoming keys are 'I' || recipient || packet hash. Values retain the peer key and packet.
    constexpr size_t prefix_size = 1 + KEY_SIZE;
    uint8_t key_bytes[prefix_size + HASH_SIZE] = {'I'};
    memcpy(key_bytes + 1, voucher.recipient.b, KEY_SIZE);
    memcpy(key_bytes + prefix_size, packet_hash.b, HASH_SIZE);
    result = exists(db, key_bytes, sizeof(key_bytes), txn);
    if (result != MDB_NOTFOUND) {
        mdb_txn_abort(txn);
        return result == 0 ? VOUCHER_OFFER_SAVED : VOUCHER_OFFER_RETRY;
    }

    MDB_cursor* cursor;
    result = mdb_cursor_open(txn, db->dbi_, &cursor);
    size_t queued = 0;
    if (result == 0) {
        MDB_val key{prefix_size, key_bytes};
        MDB_val value;
        result = mdb_cursor_get(cursor, &key, &value, MDB_SET_RANGE);
        while (result == 0 && key.mv_size == sizeof(key_bytes) &&
               memcmp(key.mv_data, key_bytes, prefix_size) == 0) {
            if (++queued == INCOMING_VOUCHER_LIMIT) {
                break;
            }
            result = mdb_cursor_get(cursor, &key, &value, MDB_NEXT);
        }
        mdb_cursor_close(cursor);
    }
    if (queued < INCOMING_VOUCHER_LIMIT && (result == 0 || result == MDB_NOTFOUND)) {
        result = put(db, key_bytes, sizeof(key_bytes), input, FS_VOUCHER_OFFER_SIZE, txn);
        if (result == 0) {
            return mdb_txn_commit(txn) == 0 ? VOUCHER_OFFER_SAVED : VOUCHER_OFFER_RETRY;
        }
    }

    mdb_txn_abort(txn);
    return VOUCHER_OFFER_RETRY;
}

BlobReply admit_voucher_offer(
    LMDB* db, const LocalAccounts& accounts, uint64_t max_blob_size,
    BufferStore* buffers, const Msg& msg
) {
    const Vec* input = msg.data;
    if (!msg.id || !input || !input->b || input->len != FS_VOUCHER_OFFER_SIZE ||
        input->len > input->cap) {
        return {FS_VOUCHER_OFFER_FAILED};
    }
    Vec* reply = grab_buff(buffers, VOUCHER_OFFER_REPLY_SIZE);
    if (!reply) {
        return {FS_VOUCHER_OFFER_FAILED};
    }

    const uint8_t* bytes = input->b + KEY_SIZE;
    Hasher hasher = new_hasher();
    hash_update(&hasher, bytes, VOUCHER_SUBMISSION_SIZE);
    HashT packet_hash = hash_finalize(&hasher);

    VoucherOfferStatus status = VOUCHER_OFFER_DENIED;
    VoucherSubmission offer;
    time_t now = time(nullptr);
    if (now < 0) {
        status = VOUCHER_OFFER_RETRY;
    } else if (parse_voucher_submission(&offer, bytes, VOUCHER_SUBMISSION_SIZE) > 0) {
        const Voucher& voucher = offer.voucher;
        if (accounts.by_key.contains(voucher.recipient) && !key_is_zero(&voucher.source_peer_key) &&
            voucher.package_size && voucher.package_size <= max_blob_size &&
            voucher.expires_at > static_cast<uint64_t>(now) &&
            offer.contact.giver == voucher.recipient && offer.feed.giver == voucher.recipient &&
            offer.contact.recipient == voucher.sender && offer.feed.recipient == voucher.sender) {
            status = save_voucher_offer(db, offer, packet_hash, input->b);
        }
    }

    vec_grow_by(reply, marshal_voucher_offer_reply(reply->b, status, &packet_hash));
    return {FS_VOUCHER_OFFER_REPLY, reply};
}
