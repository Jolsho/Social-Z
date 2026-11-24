/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "outbox.h"
#include "vouchers.h"
#include "accounts.h"
#include "sz_common/crypto.h"
#include "sz_node/utils/db.h"
#include <endian.h>

static constexpr size_t OUTBOX_LIMIT = 1024; // Entries per local account.
static constexpr size_t OUTBOX_SCAN_LIMIT = 64;
static constexpr size_t OUTBOX_KEY_SIZE = 1 + KEY_SIZE + HASH_SIZE;
static constexpr uint8_t VOUCHER_RETRY_LIMIT = 20;
static constexpr size_t VOUCHER_RETRY_RECORD_SIZE = VOUCHER_SUBMISSION_SIZE + sizeof(uint64_t) + 1;
static_assert(sizeof(FSOutboxID) == OUTBOX_KEY_SIZE - 1);

// Fixed packet sizes distinguish vouchers, invitations, and replies in the queue.
// Deferred entries append a big-endian u64 retry time. Vouchers also append a retry count byte.
static_assert(INBOX_INVITATION_SIZE + sizeof(uint64_t) < INBOX_REPLY_SIZE &&
              INBOX_REPLY_SIZE + sizeof(uint64_t) < VOUCHER_SUBMISSION_SIZE);
static size_t outbox_packet_size(size_t stored_size) {
    if (stored_size == VOUCHER_RETRY_RECORD_SIZE) {
        return VOUCHER_SUBMISSION_SIZE;
    }
    for (size_t size : {INBOX_INVITATION_SIZE, INBOX_REPLY_SIZE, VOUCHER_SUBMISSION_SIZE}) {
        if (stored_size == size || stored_size == size + sizeof(uint64_t)) {
            return size;
        }
    }
    return 0;
}

static int count_outbox(LMDB* db, MDB_txn* txn, uint8_t* owner_key, size_t& queued) {
    MDB_cursor* cursor;
    int result = mdb_cursor_open(txn, db->dbi_, &cursor);
    if (result != 0) {
        return result;
    }

    constexpr size_t owner_size = 1 + KEY_SIZE;
    // Ignore legacy bare hash keys that share the first byte.
    MDB_val key{owner_size, owner_key}, value;
    result = mdb_cursor_get(cursor, &key, &value, MDB_SET_RANGE);
    while (result == 0 && key.mv_size >= owner_size &&
           memcmp(key.mv_data, owner_key, owner_size) == 0) {
        if (key.mv_size == OUTBOX_KEY_SIZE && ++queued == OUTBOX_LIMIT) {
            break;
        }
        result = mdb_cursor_get(cursor, &key, &value, MDB_NEXT);
    }
    mdb_cursor_close(cursor);
    return result == MDB_NOTFOUND ? 0 : result;
}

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
    int result = count_outbox(db, txn, key_bytes, queued);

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

static InboxSubmissionStatus store_inbox_message(LMDB* db, const InboxRecord& record,
                                                const uint8_t* bytes, size_t size) {
    HashT hash = hash_inbox_record(&record);
    auto key = voucher_queue_key('O', record.contact_permission.recipient, hash);
    MDB_txn* txn;
    if (mdb_txn_begin(db->env_, nullptr, 0, &txn) != 0) {
        return INBOX_SUBMISSION_RETRY;
    }

    int result = exists(db, key.data(), key.size(), txn);
    if (result == MDB_NOTFOUND) {
        size_t queued = 0;
        result = count_outbox(db, txn, key.data(), queued);
        if (result == 0) {
            result = queued >= OUTBOX_LIMIT ? MDB_MAP_FULL
                                          : put(db, key.data(), key.size(), bytes, size, txn);
        }
    }
    if (result == 0) {
        result = mdb_txn_commit(txn);
    } else {
        mdb_txn_abort(txn);
    }
    if (result == 0) {
        return INBOX_SUBMISSION_QUEUED;
    }
    return result == MDB_MAP_FULL ? INBOX_SUBMISSION_FULL : INBOX_SUBMISSION_RETRY;
}

BlobReply queue_inbox_message(LMDB* db, const LocalAccounts& accounts, BufferStore* buffers, const Msg& msg) {
    const Vec* input = msg.data;
    if (!input || !input->b || input->len > input->cap) {
        return {FS_BLOB_FAILED};
    }
    Vec* reply = grab_buff(buffers, INBOX_SUBMISSION_REPLY_SIZE);
    if (!reply) {
        return {FS_BLOB_FAILED};
    }

    InboxSubmissionStatus status = INBOX_SUBMISSION_DENIED;
    size_t total = inbox_submission_size(input->b, input->len);
    if (total && total == input->len) {
        size_t size = total - INBOX_SUBMISSION_HEADER_SIZE - SIGNATURE_SIZE;
        const auto* bytes = input->b + INBOX_SUBMISSION_HEADER_SIZE;
        InboxRecord record;
        if (parse_inbox_record(&record, bytes, size) == static_cast<int>(size)) {
            const Key& sender = record.contact_permission.recipient;
            time_t now = time(nullptr);
            if (now < 0) {
                status = INBOX_SUBMISSION_RETRY;
            } else if (accounts.by_key.contains(sender) && record.invitation.expires_at > static_cast<uint64_t>(now) &&
                       verify_inbox_submission_signature(&sender, input->b, input->len)) {
                status = store_inbox_message(db, record, bytes, size);
            }
        }
    }
    marshal_inbox_submission_reply(reply->b, status);
    vec_grow_by(reply, INBOX_SUBMISSION_REPLY_SIZE);
    return {FS_BLOB_REPLY, reply};
}

BlobReply pull_outbox(LMDB* db, const LocalAccounts& accounts, BufferStore* buffers, const Msg& msg) {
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
    while (result == 0 && static_cast<const uint8_t*>(key.mv_data)[0] == 'O' &&
           key.mv_size != sizeof(key_bytes)) {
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
        size_t packet_size = outbox_packet_size(value.mv_size);
        if (!packet_size) {
            result = MDB_CORRUPTED;
            break;
        }

        FSOutboxEntry entry{};
        memcpy(&entry.id, static_cast<const uint8_t*>(key.mv_data) + 1, sizeof(entry.id));
        page.next = entry.id;
        ++scanned;

        const auto* stored = static_cast<const uint8_t*>(value.mv_data);
        uint64_t retry_at = 0;
        if (value.mv_size > packet_size) {
            memcpy(&retry_at, stored + packet_size, sizeof(retry_at));
        }
        if ((pull.include_inbox || packet_size == VOUCHER_SUBMISSION_SIZE) &&
            be64toh(retry_at) <= static_cast<uint64_t>(now)) {
            if (packet_size == VOUCHER_SUBMISSION_SIZE) {
                VoucherSubmission voucher;
                if (parse_voucher_submission(&voucher, stored, packet_size) > 0) {
                    entry.recipient = voucher.voucher.recipient;
                    entry.expires_at = voucher.voucher.expires_at;
                }
            } else {
                InboxRecord record;
                if (parse_inbox_record(&record, stored, packet_size) == packet_size) {
                    entry.recipient = record.contact_permission.giver;
                    entry.expires_at = record.invitation.expires_at;
                }
            }

            entry.local_recipient = accounts.by_key.contains(entry.recipient);
            entry.packet_size = packet_size;
            memcpy(entry.packet, stored, packet_size);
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

int cancel_outbox_vouchers(LMDB* db, const Key& owner, const Key& source_peer, const HashT& label) {
    if (key_is_zero(&source_peer)) {
        return 0;
    }
    MDB_txn* txn;
    int result = mdb_txn_begin(db->env_, nullptr, 0, &txn);
    if (result != 0) {
        return result;
    }

    MDB_cursor* cursor;
    result = mdb_cursor_open(txn, db->dbi_, &cursor);
    bool removed = false;
    if (result == 0) {
        uint8_t prefix[1 + KEY_SIZE] = {'O'};
        memcpy(prefix + 1, owner.b, KEY_SIZE);
        MDB_val key{sizeof(prefix), prefix}, value;
        result = mdb_cursor_get(cursor, &key, &value, MDB_SET_RANGE);
        while (result == 0 && key.mv_size >= sizeof(prefix) &&
               memcmp(key.mv_data, prefix, sizeof(prefix)) == 0) {
            if (key.mv_size == OUTBOX_KEY_SIZE && outbox_packet_size(value.mv_size) == VOUCHER_SUBMISSION_SIZE) {
                const auto* packet = static_cast<const uint8_t*>(value.mv_data);
                Voucher voucher;
                if (unmarshal_voucher(packet + VOUCHER_SUBMISSION_SIZE - VOUCHER_SIZE,
                                      VOUCHER_SIZE, &voucher) == VOUCHER_SIZE &&
                    voucher.source_peer_key == source_peer && hash_is_equal(&voucher.source_label, &label)) {
                    result = mdb_cursor_del(cursor, 0);
                    if (result != 0) {
                        break;
                    }
                    removed = true;
                }
            }
            result = mdb_cursor_get(cursor, &key, &value, MDB_NEXT);
        }
        mdb_cursor_close(cursor);
    }

    if (result == MDB_NOTFOUND) {
        result = 0;
    }
    if (result == 0 && removed) {
        return mdb_txn_commit(txn);
    }
    mdb_txn_abort(txn);
    return result;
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
    if (result == 0) {
        const auto* packet = static_cast<const uint8_t*>(value.mv_data);
        uint8_t retries = value.mv_size == VOUCHER_RETRY_RECORD_SIZE ? packet[value.mv_size - 1] : 0;
        size_t size = outbox_packet_size(value.mv_size);
        if (!update.retry_at || retries >= VOUCHER_RETRY_LIMIT) {
            result = mdb_del(txn, db->dbi_, &key, nullptr);
        } else if (size) {
            uint8_t stored[VOUCHER_RETRY_RECORD_SIZE];
            uint64_t retry_at = htobe64(update.retry_at);
            memcpy(stored, packet, size);
            memcpy(stored + size, &retry_at, sizeof(retry_at));
            size_t stored_size = size + sizeof(retry_at);
            if (size == VOUCHER_SUBMISSION_SIZE) {
                stored[stored_size++] = retries + 1;
            }
            value = {stored_size, stored};
            result = mdb_put(txn, db->dbi_, &key, &value, 0);
        } else {
            result = MDB_CORRUPTED;
        }
    }

    if (result == 0) {
        result = mdb_txn_commit(txn);
    } else {
        mdb_txn_abort(txn);
    }
    return {result == 0 || result == MDB_NOTFOUND ? FS_OUTBOX_REPLY : FS_OUTBOX_FAILED};
}
