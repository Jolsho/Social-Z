/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "vouchers.h"
#include "accounts.h"
#include "permissions.h"
#include "sz_node/utils/db.h"
#include "sz_common/crypto.h"
#include <cerrno>
#include <endian.h>

static constexpr size_t INCOMING_VOUCHER_LIMIT = 1024;
static constexpr size_t INCOMING_PREFIX_SIZE = 1 + KEY_SIZE;

static auto incoming_key(const FSVoucherID& id) {
    std::array<uint8_t, INCOMING_PREFIX_SIZE + HASH_SIZE> key{'I'};
    memcpy(key.data() + 1, id.recipient.b, KEY_SIZE);
    memcpy(key.data() + INCOMING_PREFIX_SIZE, id.packet_hash.b, HASH_SIZE);
    return key;
}

static auto ready_key(const Key& recipient, const HashT& voucher_hash) {
    auto key = incoming_key({recipient, voucher_hash});
    key[0] = 'R';
    return key;
}

static int check_offer_permissions(LMDB* db, MDB_txn* txn, const VoucherSubmission& offer) {
    auto contact = permission_registry_key(offer.voucher.recipient, offer.feed.contact_hash);
    auto feed = permission_registry_key(offer.voucher.recipient, offer.voucher.permission_hash);
    int result = exists(db, contact.data(), contact.size(), txn);
    return result == 0 ? exists(db, feed.data(), feed.size(), txn) : result;
}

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
    int result = check_offer_permissions(db, txn, offer);
    if (result != 0) {
        mdb_txn_abort(txn);
        return result == MDB_NOTFOUND ? VOUCHER_OFFER_DENIED : VOUCHER_OFFER_RETRY;
    }

    // Incoming keys are 'I' || recipient || packet hash. Values retain the peer key and packet.
    auto key_bytes = incoming_key({voucher.recipient, packet_hash});
    result = exists(db, key_bytes.data(), key_bytes.size(), txn);
    if (result == MDB_NOTFOUND) {
        auto ready = ready_key(voucher.recipient, signed_voucher);
        result = exists(db, ready.data(), ready.size(), txn);
    }
    if (result != MDB_NOTFOUND) {
        mdb_txn_abort(txn);
        return result == 0 ? VOUCHER_OFFER_SAVED : VOUCHER_OFFER_RETRY;
    }

    MDB_cursor* cursor;
    result = mdb_cursor_open(txn, db->dbi_, &cursor);
    size_t queued = 0;
    if (result == 0) {
        // Keep the existing per-recipient cap across pending and ready vouchers.
        for (uint8_t prefix : {'I', 'R'}) {
            key_bytes[0] = prefix;
            MDB_val key{INCOMING_PREFIX_SIZE, key_bytes.data()}, value;
            result = mdb_cursor_get(cursor, &key, &value, MDB_SET_RANGE);
            while (result == 0 && key.mv_size == key_bytes.size() &&
                   memcmp(key.mv_data, key_bytes.data(), INCOMING_PREFIX_SIZE) == 0) {
                if (++queued == INCOMING_VOUCHER_LIMIT) {
                    break;
                }
                result = mdb_cursor_get(cursor, &key, &value, MDB_NEXT);
            }
            if (queued == INCOMING_VOUCHER_LIMIT || (result != 0 && result != MDB_NOTFOUND)) {
                break;
            }
        }
        mdb_cursor_close(cursor);
        key_bytes[0] = 'I';
    }
    if (queued < INCOMING_VOUCHER_LIMIT && (result == 0 || result == MDB_NOTFOUND)) {
        result = put(db, key_bytes.data(), key_bytes.size(), input, FS_VOUCHER_OFFER_SIZE, txn);
        if (result == 0) {
            return mdb_txn_commit(txn) == 0 ? VOUCHER_OFFER_SAVED : VOUCHER_OFFER_RETRY;
        }
    }

    mdb_txn_abort(txn);
    return VOUCHER_OFFER_RETRY;
}

int load_admitted_voucher(LMDB* db, const FSVoucherID& id, Voucher& voucher) {
    MDB_txn* txn;
    int result = mdb_txn_begin(db->env_, nullptr, MDB_RDONLY, &txn);
    if (result != 0) {
        return result;
    }

    auto key_bytes = incoming_key(id);
    MDB_val key{key_bytes.size(), key_bytes.data()}, value;
    result = mdb_get(txn, db->dbi_, &key, &value);
    if (result == 0) {
        VoucherSubmission offer;
        const auto* bytes = static_cast<const uint8_t*>(value.mv_data);
        if (value.mv_size == FS_VOUCHER_OFFER_SIZE &&
            parse_voucher_submission(&offer, bytes + KEY_SIZE, VOUCHER_SUBMISSION_SIZE) > 0) {
            result = check_offer_permissions(db, txn, offer);
            if (result == 0) {
                voucher = offer.voucher;
            }
        } else {
            result = MDB_CORRUPTED;
        }
    }
    mdb_txn_abort(txn);
    return result;
}

int mark_voucher_ready(LMDB* db, const FSVoucherID& id, const Voucher& voucher) {
    time_t now = time(nullptr);
    if (now < 0) {
        return EIO;
    }
    MDB_txn* txn;
    int result = mdb_txn_begin(db->env_, nullptr, 0, &txn);
    if (result != 0) {
        return result;
    }

    auto pending = incoming_key(id);
    auto ready = ready_key(id.recipient, hash_voucher(&voucher));
    MDB_val pending_id{pending.size(), pending.data()}, offer;
    result = mdb_get(txn, db->dbi_, &pending_id, &offer);
    if (result == 0 && offer.mv_size == FS_VOUCHER_OFFER_SIZE) {
        // Ready rows use the client ACK ID and retain the complete original submission.
        uint64_t ready_at = htobe64(static_cast<uint64_t>(now));
        uint8_t record[sizeof(ready_at) + VOUCHER_SUBMISSION_SIZE];
        memcpy(record, &ready_at, sizeof(ready_at));
        const auto* bytes = static_cast<const uint8_t*>(offer.mv_data);
        memcpy(record + sizeof(ready_at), bytes + KEY_SIZE, VOUCHER_SUBMISSION_SIZE);

        MDB_val ready_id{ready.size(), ready.data()}, value{sizeof(record), record};
        result = mdb_put(txn, db->dbi_, &ready_id, &value, MDB_NOOVERWRITE);
        if (result == 0 || result == MDB_KEYEXIST) {
            result = mdb_del(txn, db->dbi_, &pending_id, nullptr);
        }
    } else if (result == 0) {
        result = MDB_CORRUPTED;
    }
    if (result == 0) {
        return mdb_txn_commit(txn);
    }
    mdb_txn_abort(txn);
    return result;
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
