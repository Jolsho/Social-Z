/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "vouchers.h"
#include "accounts.h"
#include "sz_node/utils/db.h"
#include <algorithm>
#include <cerrno>
#include <ctime>
#include <endian.h>
#include <vector>

// Ready values store sequence:u64, ready_at:u64, then one complete submission.
static constexpr size_t OLD_RECORD_SIZE = sizeof(uint64_t) + VOUCHER_SUBMISSION_SIZE;
static constexpr size_t RECORD_SIZE = sizeof(uint64_t) + OLD_RECORD_SIZE;
static constexpr size_t OWNER_PREFIX_SIZE = 1 + KEY_SIZE;

static uint64_t read_u64(const void* bytes) {
    uint64_t value;
    memcpy(&value, bytes, sizeof(value));
    return be64toh(value);
}

static int number_ready_record(LMDB* db, MDB_txn* txn, const VoucherQueueKey& ready,
                               const void* timestamp_and_packet) {
    std::array<uint8_t, OWNER_PREFIX_SIZE> counter;
    memcpy(counter.data(), ready.data(), counter.size());
    counter[0] = 'S';
    MDB_val counter_id{counter.size(), counter.data()}, value;
    int status = mdb_get(txn, db->dbi_, &counter_id, &value);
    uint64_t last = 0;
    if (status == 0) {
        if (value.mv_size != sizeof(last)) {
            return MDB_CORRUPTED;
        }
        last = read_u64(value.mv_data);
    } else if (status != MDB_NOTFOUND) {
        return status;
    }
    if (last == UINT64_MAX) {
        return EOVERFLOW;
    }

    uint64_t sequence = htobe64(last + 1);
    uint8_t record[RECORD_SIZE];
    memcpy(record, &sequence, sizeof(sequence));
    // Copy the old value before another write can invalidate its LMDB pointer.
    memcpy(record + sizeof(sequence), timestamp_and_packet, OLD_RECORD_SIZE);
    status = put(db, counter.data(), counter.size(), record, sizeof(sequence), txn);
    return status == 0 ? put(db, ready.data(), ready.size(), record, sizeof(record), txn) : status;
}

int number_existing_ready_vouchers(LMDB* db) {
    MDB_txn* txn;
    int status = mdb_txn_begin(db->env_, nullptr, 0, &txn);
    if (status != 0) {
        return status;
    }

    // Pre-pagination records only had a timestamp. Keep their order during the upgrade.
    struct OldReady { VoucherQueueKey key; uint64_t ready_at; };
    std::vector<OldReady> old;
    MDB_cursor* cursor;
    status = mdb_cursor_open(txn, db->dbi_, &cursor);
    if (status == 0) {
        uint8_t prefix = 'R';
        MDB_val key{1, &prefix}, value;
        status = mdb_cursor_get(cursor, &key, &value, MDB_SET_RANGE);
        while (status == 0 && static_cast<const uint8_t*>(key.mv_data)[0] == prefix) {
            if (key.mv_size == VoucherQueueKey{}.size() && value.mv_size == OLD_RECORD_SIZE) {
                OldReady row;
                memcpy(row.key.data(), key.mv_data, row.key.size());
                row.ready_at = read_u64(value.mv_data);
                old.push_back(row);
            }
            status = mdb_cursor_get(cursor, &key, &value, MDB_NEXT);
        }
        mdb_cursor_close(cursor);
    }
    if (status != 0 && status != MDB_NOTFOUND) {
        mdb_txn_abort(txn);
        return status;
    }

    std::sort(old.begin(), old.end(), [](const OldReady& a, const OldReady& b) {
        return a.ready_at == b.ready_at ? a.key < b.key : a.ready_at < b.ready_at;
    });
    for (auto& row : old) {
        MDB_val key{row.key.size(), row.key.data()}, value;
        status = mdb_get(txn, db->dbi_, &key, &value);
        if (status == 0) {
            status = number_ready_record(db, txn, row.key, value.mv_data);
        }
        if (status != 0) {
            mdb_txn_abort(txn);
            return status;
        }
    }
    return mdb_txn_commit(txn);
}

int mark_voucher_ready(LMDB* db, const FSVoucherID& id, const Voucher& voucher) {
    time_t now = time(nullptr);
    if (now < 0) {
        return EIO;
    }
    MDB_txn* txn;
    int status = mdb_txn_begin(db->env_, nullptr, 0, &txn);
    if (status != 0) {
        return status;
    }

    auto pending = voucher_queue_key('I', id.recipient, id.packet_hash);
    auto ready = voucher_queue_key('R', id.recipient, hash_voucher(&voucher));
    status = exists(db, ready.data(), ready.size(), txn);
    if (status == MDB_NOTFOUND) {
        MDB_val key{pending.size(), pending.data()}, offer;
        status = mdb_get(txn, db->dbi_, &key, &offer);
        if (status == 0 && valid_pending_voucher_size(offer.mv_size)) {
            uint64_t ready_at = htobe64(static_cast<uint64_t>(now));
            uint8_t record[OLD_RECORD_SIZE];
            memcpy(record, &ready_at, sizeof(ready_at));
            const auto* bytes = static_cast<const uint8_t*>(offer.mv_data);
            memcpy(record + sizeof(ready_at), bytes + KEY_SIZE, VOUCHER_SUBMISSION_SIZE);
            status = number_ready_record(db, txn, ready, record);
        } else if (status == 0) {
            status = MDB_CORRUPTED;
        }
    }
    if (status == 0) {
        status = del(db, pending.data(), pending.size(), txn);
        if (status == 0) {
            return mdb_txn_commit(txn);
        }
    }
    mdb_txn_abort(txn);
    return status;
}

BlobReply get_ready_vouchers(LMDB* db, const LocalAccounts& accounts, BufferStore* buffers,
                             const Msg& msg) {
    Request request{};
    InboxResponse response{.status = INBOX_RESPONSE_DENIED};
    InboxBlockHeader block{};
    std::array<const uint8_t*, VOUCHER_INBOX_PAGE_CAP> packets{};
    MDB_txn* txn = nullptr;

    const Vec* input = msg.data;
    if (input && input->len == INBOX_GET_REQUEST_SIZE && input->len <= input->cap &&
        parse_request(&request, input->b, input->len) == 0 && request.kind == REQUEST_VOUCHER_INBOX_GET &&
        accounts.by_key.contains(request.data.inbox.owner) && verify_inbox_request_signature(&request)) {
        if (mdb_txn_begin(db->env_, nullptr, MDB_RDONLY, &txn) != 0) {
            return {FS_BLOB_FAILED};
        }
        MDB_cursor* cursor;
        if (mdb_cursor_open(txn, db->dbi_, &cursor) != 0) {
            mdb_txn_abort(txn);
            return {FS_BLOB_FAILED};
        }

        const auto& inbox = request.data.inbox;
        auto prefix = voucher_queue_key('R', inbox.owner, {});
        MDB_val key{OWNER_PREFIX_SIZE, prefix.data()}, value;
        int status = mdb_cursor_get(cursor, &key, &value, MDB_SET_RANGE);
        while (status == 0 && key.mv_size == prefix.size() &&
               memcmp(key.mv_data, prefix.data(), OWNER_PREFIX_SIZE) == 0) {
            if (value.mv_size != RECORD_SIZE || !read_u64(value.mv_data)) {
                status = MDB_CORRUPTED;
                break;
            }
            uint64_t index = read_u64(value.mv_data) - 1;
            uint64_t block_id = index / packets.size() + 1;
            if (!inbox.before_block_id || block_id < inbox.before_block_id) {
                if (block_id > block.id) {
                    response.has_older |= block.id != 0;
                    block.id = block_id;
                    block.payload_size = 0;
                    packets.fill(nullptr);
                }
                if (block_id == block.id) {
                    const auto* bytes = static_cast<const uint8_t*>(value.mv_data);
                    packets[index % packets.size()] = bytes + 2 * sizeof(uint64_t);
                    block.payload_size += VOUCHER_SUBMISSION_SIZE;
                } else {
                    response.has_older = true;
                }
            }
            status = mdb_cursor_get(cursor, &key, &value, MDB_NEXT);
        }
        mdb_cursor_close(cursor);
        if (status != 0 && status != MDB_NOTFOUND) {
            mdb_txn_abort(txn);
            return {FS_BLOB_FAILED};
        }
        response.status = INBOX_RESPONSE_OK;
        if (block.id) {
            block.expires_at = UINT64_MAX; // Ready retention is independent of redemption expiry.
            response.page_size = INBOX_BLOCK_HEADER_SIZE + block.payload_size;
        }
    }

    Vec* reply = grab_buff(buffers, INBOX_GET_RESPONSE_SIZE + response.page_size);
    if (reply) {
        vec_grow_by(reply, marshal_inbox_response(reply->b, REQUEST_VOUCHER_INBOX_GET, &response));
        if (block.id) {
            vec_grow_by(reply, marshal_inbox_block_header(reply->c, &block));
            for (size_t i = packets.size(); i > 0; --i) {
                if (packets[i - 1]) {
                    vec_write(reply, packets[i - 1], VOUCHER_SUBMISSION_SIZE);
                }
            }
        }
    }
    if (txn) {
        mdb_txn_abort(txn);
    }
    return {reply ? FS_BLOB_REPLY : FS_BLOB_FAILED, reply};
}

static int acknowledge_voucher(LMDB* db, MDB_txn* txn, const Key& owner, const HashT& digest, uint64_t now) {
    auto ready = voucher_queue_key('R', owner, digest);
    MDB_val key{ready.size(), ready.data()}, value;
    int status = mdb_get(txn, db->dbi_, &key, &value);
    if (status != 0) {
        return status == MDB_NOTFOUND ? 0 : status;
    }

    Voucher voucher;
    const auto* bytes = static_cast<const uint8_t*>(value.mv_data);
    if (value.mv_size != RECORD_SIZE ||
        unmarshal_voucher(bytes + RECORD_SIZE - VOUCHER_SIZE, VOUCHER_SIZE, &voucher) != VOUCHER_SIZE) {
        return MDB_CORRUPTED;
    }

    // Reclaim the ready slot and keep just the receipt key while this voucher can be offered again.
    status = del(db, ready.data(), ready.size(), txn);
    if (status == 0 && voucher.expires_at > now) {
        auto receipt = voucher_receipt_key(voucher.expires_at, owner, digest);
        status = put(db, receipt.data(), receipt.size(), receipt.data(), 0, txn);
    }
    return status;
}

BlobReply ack_ready_vouchers(LMDB* db, const LocalAccounts& accounts, BufferStore* buffers,
                             const Msg& msg) {
    const Vec* input = msg.data;
    if (!input || input->len > input->cap || input->len > PERMISSION_BATCH_MAX_SIZE) {
        return {FS_BLOB_FAILED};
    }
    Vec* reply = grab_buff(buffers, HASH_BATCH_RESPONSE_SIZE);
    if (!reply) {
        return {FS_BLOB_FAILED};
    }

    HashT hashes[PERMISSION_BATCH_MAX_COUNT];
    Request request{};
    auto& batch = request.data.hash_batch;
    batch.hashes = hashes;
    batch.capacity = PERMISSION_BATCH_MAX_COUNT;
    HashBatchStatus result = HASH_BATCH_REJECTED;
    MDB_txn* txn;
    time_t now = time(nullptr);
    if (now >= 0 && parse_request(&request, input->b, input->len) == 0 &&
        request.kind == REQUEST_VOUCHER_INBOX_ACK &&
        batch.count && accounts.by_key.contains(batch.owner) && valid_hash_batch_request(&request) &&
        mdb_txn_begin(db->env_, nullptr, 0, &txn) == 0) {
        int status = 0;
        for (uint32_t i = 0; i < batch.count && status == 0; ++i) {
            status = acknowledge_voucher(db, txn, batch.owner, hashes[i], now);
        }
        if (status != 0) {
            mdb_txn_abort(txn);
        } else if (mdb_txn_commit(txn) == 0) {
            result = HASH_BATCH_APPLIED;
        }
    }

    vec_grow_by(reply, marshal_hash_batch_response(reply->b, REQUEST_VOUCHER_INBOX_ACK, result));
    return {FS_BLOB_REPLY, reply};
}

void expire_voucher_receipts(LMDB* db, uint64_t now) {
    MDB_txn* txn;
    if (mdb_txn_begin(db->env_, nullptr, 0, &txn) != 0) {
        return;
    }

    MDB_cursor* cursor;
    int status = mdb_cursor_open(txn, db->dbi_, &cursor);
    size_t removed = 0;
    if (status == 0) {
        uint8_t prefix = VOUCHER_RECEIPT_PREFIX;
        MDB_val key{1, &prefix}, value;
        status = mdb_cursor_get(cursor, &key, &value, MDB_SET_RANGE);
        for (size_t scanned = 0; status == 0 && scanned < 64; ++scanned) {
            const auto* bytes = static_cast<const uint8_t*>(key.mv_data);
            if (bytes[0] != prefix) {
                break;
            }
            if (key.mv_size == VoucherReceiptKey{}.size()) {
                if (read_u64(bytes + 1) > now) {
                    break;
                }
                status = mdb_cursor_del(cursor, 0);
                if (status != 0) {
                    break;
                }
                ++removed;
            }
            status = mdb_cursor_get(cursor, &key, &value, MDB_NEXT);
        }
        mdb_cursor_close(cursor);
    }

    if (removed && (status == 0 || status == MDB_NOTFOUND)) {
        mdb_txn_commit(txn);
    } else {
        mdb_txn_abort(txn);
    }
}
