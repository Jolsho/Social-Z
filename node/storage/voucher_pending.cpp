/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "vouchers.h"
#include "sz_common/crypto.h"
#include "sz_node/utils/db.h"
#include <ctime>
#include <endian.h>

static constexpr size_t REDEMPTION_SCAN_LIMIT = 64;
static_assert(sizeof(FSVoucherID) == KEY_SIZE + HASH_SIZE);

BlobReply pull_pending_vouchers(LMDB* db, BufferStore* buffers, const Msg& msg) {
    const Vec* input = msg.data;
    if (!input || !input->b || input->len != sizeof(FSRedemptionPull) || input->len > input->cap) {
        return {FS_REDEMPTION_FAILED};
    }
    FSRedemptionPull pull;
    memcpy(&pull, input->b, sizeof(pull));
    time_t now = time(nullptr);
    if (now < 0 || !pull.limit || pull.limit > FS_REDEMPTION_PAGE_CAP) {
        return {FS_REDEMPTION_FAILED};
    }

    auto bytes = voucher_queue_key('I', pull.after.recipient, pull.after.packet_hash);
    MDB_val key{key_is_zero(&pull.after.recipient) ? 1 : bytes.size(), bytes.data()}, value;
    Vec* reply = grab_buff(buffers, sizeof(FSRedemptionPage) + pull.limit * sizeof(FSRedemptionEntry));
    MDB_txn* txn;
    if (!reply || mdb_txn_begin(db->env_, nullptr, 0, &txn) != 0) {
        put_buff(buffers, reply);
        return {FS_REDEMPTION_FAILED};
    }

    FSRedemptionPage page{};
    vec_grow_by(reply, sizeof(page));
    std::array<VoucherQueueKey, REDEMPTION_SCAN_LIMIT> expired;
    size_t expired_count = 0;
    MDB_cursor* cursor;
    int status = mdb_cursor_open(txn, db->dbi_, &cursor);
    if (status == 0) {
        status = mdb_cursor_get(cursor, &key, &value, MDB_SET_RANGE);
        if (status == 0 && key.mv_size == bytes.size() &&
            memcmp(key.mv_data, bytes.data(), bytes.size()) == 0) {
            status = mdb_cursor_get(cursor, &key, &value, MDB_NEXT);
        }
        for (size_t scanned = 0; status == 0; ++scanned) {
            const auto* row_key = static_cast<const uint8_t*>(key.mv_data);
            if (key.mv_size != bytes.size() || row_key[0] != 'I') {
                break;
            }
            if (page.count == pull.limit || scanned == REDEMPTION_SCAN_LIMIT) {
                page.more = true;
                break;
            }

            Voucher voucher;
            const auto* stored = static_cast<const uint8_t*>(value.mv_data);
            // The voucher is the last field of the admitted submission, before any retry time.
            if (!valid_pending_voucher_size(value.mv_size) ||
                unmarshal_voucher(stored + FS_VOUCHER_OFFER_SIZE - VOUCHER_SIZE,
                                  VOUCHER_SIZE, &voucher) != VOUCHER_SIZE) {
                status = MDB_CORRUPTED;
                break;
            }
            memcpy(&page.next, row_key + 1, sizeof(page.next));
            uint64_t retry_at = 0;
            if (value.mv_size == FS_DEFERRED_VOUCHER_SIZE) {
                memcpy(&retry_at, stored + FS_VOUCHER_OFFER_SIZE, sizeof(retry_at));
            }

            if (voucher.expires_at <= static_cast<uint64_t>(now)) {
                memcpy(expired[expired_count++].data(), row_key, bytes.size());
            } else if (be64toh(retry_at) <= static_cast<uint64_t>(now)) {
                FSRedemptionEntry entry{page.next, voucher.source_peer_key,
                                        hash_voucher(&voucher), voucher.expires_at};
                vec_write(reply, &entry, sizeof(entry));
                ++page.count;
            }
            status = mdb_cursor_get(cursor, &key, &value, MDB_NEXT);
        }
        mdb_cursor_close(cursor);
    }

    if (status == MDB_NOTFOUND) {
        status = 0;
    }
    for (size_t i = 0; i < expired_count && status == 0; ++i) {
        status = del(db, expired[i].data(), expired[i].size(), txn);
    }
    if (status == 0 && expired_count) {
        status = mdb_txn_commit(txn);
    } else {
        mdb_txn_abort(txn);
    }
    if (status != 0) {
        put_buff(buffers, reply);
        return {FS_REDEMPTION_FAILED};
    }
    memcpy(reply->b, &page, sizeof(page));
    return {FS_REDEMPTION_PAGE, reply};
}

BlobReply update_pending_voucher(LMDB* db, const Msg& msg) {
    const Vec* input = msg.data;
    if (!input || !input->b || input->len != sizeof(FSRedemptionUpdate) || input->len > input->cap) {
        return {FS_REDEMPTION_FAILED};
    }
    FSRedemptionUpdate update;
    memcpy(&update, input->b, sizeof(update));

    auto bytes = voucher_queue_key('I', update.id.recipient, update.id.packet_hash);
    MDB_val key{bytes.size(), bytes.data()}, value;
    MDB_txn* txn;
    if (mdb_txn_begin(db->env_, nullptr, 0, &txn) != 0) {
        return {FS_REDEMPTION_FAILED};
    }
    int status = mdb_get(txn, db->dbi_, &key, &value);
    if (status == 0 && !update.retry_at) {
        status = mdb_del(txn, db->dbi_, &key, nullptr);
    } else if (status == 0 && valid_pending_voucher_size(value.mv_size)) {
        uint8_t record[FS_DEFERRED_VOUCHER_SIZE];
        uint64_t retry_at = htobe64(update.retry_at);
        memcpy(record, value.mv_data, FS_VOUCHER_OFFER_SIZE);
        memcpy(record + FS_VOUCHER_OFFER_SIZE, &retry_at, sizeof(retry_at));
        value = {sizeof(record), record};
        status = mdb_put(txn, db->dbi_, &key, &value, 0);
    } else if (status == 0) {
        status = MDB_CORRUPTED;
    }

    if (status == 0) {
        status = mdb_txn_commit(txn);
    } else {
        mdb_txn_abort(txn);
    }
    return {status == 0 || status == MDB_NOTFOUND ? FS_REDEMPTION_UPDATED : FS_REDEMPTION_FAILED};
}
