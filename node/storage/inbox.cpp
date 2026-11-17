/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "inbox.h"
#include "accounts.h"
#include "sz_common/requests/requests.h"
#include <array>
#include <cerrno>
#include <ctime>
#include <endian.h>

static constexpr size_t OWNER_PREFIX_SIZE = 1 + KEY_SIZE;
static constexpr uint32_t BLOCK_BYTES = 64 * 1024;
static constexpr uint64_t RETENTION = 24 * 60 * 60;

// 'b' || owner holds the last allocated block ID. Adding the ID selects its block.
// 'm' || owner || message hash holds the block ID in big-endian.
static auto block_key(const Key& owner, uint64_t id) {
    std::array<uint8_t, OWNER_PREFIX_SIZE + sizeof(id)> key{'b'};
    memcpy(key.data() + 1, owner.b, KEY_SIZE);
    id = htobe64(id);
    memcpy(key.data() + OWNER_PREFIX_SIZE, &id, sizeof(id));
    return key;
}

static auto message_key(const Key& owner, const HashT& hash) {
    std::array<uint8_t, OWNER_PREFIX_SIZE + HASH_SIZE> key{'m'};
    memcpy(key.data() + 1, owner.b, KEY_SIZE);
    memcpy(key.data() + OWNER_PREFIX_SIZE, hash.b, HASH_SIZE);
    return key;
}

static int read_block(InboxBlockHeader& block, const MDB_val& value) {
    if (value.mv_size < INBOX_BLOCK_HEADER_SIZE || value.mv_size > BLOCK_BYTES ||
        parse_inbox_block_header(&block, static_cast<const uint8_t*>(value.mv_data),
                                 INBOX_BLOCK_HEADER_SIZE) != INBOX_BLOCK_HEADER_SIZE ||
        block.payload_size != value.mv_size - INBOX_BLOCK_HEADER_SIZE) {
        return MDB_CORRUPTED;
    }
    return 0;
}

static int find_message_block(LMDB* db, MDB_txn* txn, const Key& owner, const HashT& hash,
                              InboxBlockHeader& block) {
    auto index = message_key(owner, hash);
    MDB_val key{index.size(), index.data()}, value;
    int result = mdb_get(txn, db->dbi_, &key, &value);
    if (result != 0) {
        return result;
    }

    uint64_t id;
    if (value.mv_size != sizeof(id)) {
        return MDB_CORRUPTED;
    }
    memcpy(&id, value.mv_data, sizeof(id));
    id = be64toh(id);
    auto bytes = block_key(owner, id);
    key = {bytes.size(), bytes.data()};
    result = mdb_get(txn, db->dbi_, &key, &value);
    if (result == 0 && (read_block(block, value) || block.id != id)) {
        return MDB_CORRUPTED;
    }
    return result;
}

int append_inbox_record(LMDB* db, MDB_txn* txn, BufferStore* buffers, const Key& owner,
                        const InboxRecord& record, uint64_t now) {
    uint8_t encoded[INBOX_RECORD_MAX_SIZE];
    size_t size = marshal_inbox_record(encoded, &record);
    if (!size || now > UINT64_MAX - RETENTION) {
        return EINVAL;
    }

    HashT hash = hash_inbox_record(&record);
    InboxBlockHeader block;
    int result = find_message_block(db, txn, owner, hash, block);
    if (result == 0 && block.expires_at > now) {
        return 0;
    }
    if (result != 0 && result != MDB_NOTFOUND) {
        return result;
    }

    auto counter = block_key(owner, 0);
    MDB_val key{OWNER_PREFIX_SIZE, counter.data()}, value;
    result = mdb_get(txn, db->dbi_, &key, &value);
    block = {};
    if (result == 0) {
        uint64_t id;
        if (value.mv_size != sizeof(id)) {
            return MDB_CORRUPTED;
        }
        memcpy(&id, value.mv_data, sizeof(id));
        block.id = be64toh(id);
        auto last = block_key(owner, block.id);
        key = {last.size(), last.data()};
        result = mdb_get(txn, db->dbi_, &key, &value);
        if (result != 0 && result != MDB_NOTFOUND) {
            return result;
        }
        if (result == 0 && (read_block(block, value) || block.id != be64toh(id))) {
            return MDB_CORRUPTED;
        }
    } else if (result != MDB_NOTFOUND) {
        return result;
    }

    bool rollover = block.expires_at <= now ||
        size > BLOCK_BYTES - INBOX_BLOCK_HEADER_SIZE - block.payload_size;
    if (rollover) {
        if (block.id >= UINT64_MAX - 1) {
            return EOVERFLOW;
        }
        ++block.id;
        block.payload_size = 0;
        uint64_t id = htobe64(block.id);
        result = put(db, counter.data(), OWNER_PREFIX_SIZE, reinterpret_cast<const uint8_t*>(&id),
                     sizeof(id), txn);
        if (result != 0) {
            return result;
        }
    }

    size_t page_size = INBOX_BLOCK_HEADER_SIZE + block.payload_size + size;
    Vec* page = grab_buff(buffers, page_size);
    if (!page) {
        return ENOMEM;
    }
    if (block.payload_size) {
        memcpy(page->b + INBOX_BLOCK_HEADER_SIZE,
               static_cast<const uint8_t*>(value.mv_data) + INBOX_BLOCK_HEADER_SIZE,
               block.payload_size);
    }

    size_t offset = INBOX_BLOCK_HEADER_SIZE + block.payload_size;
    block.payload_size += size;
    block.expires_at = now + RETENTION;
    marshal_inbox_block_header(page->b, &block);
    memcpy(page->b + offset, encoded, size);
    auto id = block_key(owner, block.id);
    result = put(db, id.data(), id.size(), page->b, page_size, txn);
    put_buff(buffers, page);
    if (result != 0) {
        return result;
    }

    auto index = message_key(owner, hash);
    return put(db, index.data(), index.size(), id.data() + OWNER_PREFIX_SIZE, sizeof(block.id), txn);
}

static int read_page(LMDB* db, MDB_txn* txn, BufferStore* buffers, Vec*& reply, InboxResponse& response,
                     const InboxRequest& request, uint64_t now) {
    MDB_cursor* cursor;
    int result = mdb_cursor_open(txn, db->dbi_, &cursor);
    if (result != 0) {
        return result;
    }

    auto before = block_key(request.owner, request.before_block_id ? request.before_block_id : UINT64_MAX);
    MDB_val key{before.size(), before.data()}, value;
    result = mdb_cursor_get(cursor, &key, &value, MDB_SET_RANGE);
    if (result == 0 || result == MDB_NOTFOUND) {
        result = mdb_cursor_get(cursor, &key, &value, result == 0 ? MDB_PREV : MDB_LAST);
    }

    while (result == 0 && key.mv_size == before.size() &&
           memcmp(key.mv_data, before.data(), OWNER_PREFIX_SIZE) == 0) {
        InboxBlockHeader block;
        result = read_block(block, value);
        if (result != 0) {
            break;
        }
        if (block.expires_at > now && block.payload_size) {
            if (response.page_size) {
                response.has_older = true;
                break;
            }

            Vec* page = grab_buff(buffers, INBOX_GET_RESPONSE_SIZE + value.mv_size);
            if (!page) {
                result = ENOMEM;
                break;
            }
            put_buff(buffers, reply);
            reply = page;
            response.page_size = value.mv_size;
            uint8_t* body = reply->b + INBOX_GET_RESPONSE_SIZE;
            const auto* bytes = static_cast<const uint8_t*>(value.mv_data);
            memcpy(body, bytes, INBOX_BLOCK_HEADER_SIZE);

            // Blocks append in arrival order. Copy records from the end of the reply backward.
            const uint8_t* record = bytes + INBOX_BLOCK_HEADER_SIZE;
            size_t remaining = block.payload_size;
            uint8_t* end = body + value.mv_size;
            while (remaining) {
                InboxRecord parsed;
                int consumed = parse_inbox_record(&parsed, record, remaining);
                if (consumed <= 0) {
                    result = MDB_CORRUPTED;
                    break;
                }
                end -= consumed;
                memcpy(end, record, consumed);
                record += consumed;
                remaining -= consumed;
            }
            if (result != 0) {
                break;
            }
        }
        result = mdb_cursor_get(cursor, &key, &value, MDB_PREV);
    }
    mdb_cursor_close(cursor);
    return result == MDB_NOTFOUND ? 0 : result;
}

BlobReply get_inbox_page(LMDB* db, const LocalAccounts& accounts, BufferStore* buffers,
                         const Msg& msg) {
    Request request{};
    const Vec* input = msg.data;
    bool authorized = input && input->len == INBOX_GET_REQUEST_SIZE && input->len <= input->cap &&
        parse_request(&request, input->b, input->len) == 0 && request.kind == REQUEST_INBOX_GET &&
        accounts.by_key.contains(request.data.inbox.owner) && verify_inbox_request_signature(&request);

    Vec* reply = grab_buff(buffers, INBOX_GET_RESPONSE_SIZE);
    if (!reply) {
        return {FS_BLOB_FAILED};
    }

    InboxResponse response{.status = INBOX_RESPONSE_DENIED};
    if (authorized) {
        time_t now = time(nullptr);
        MDB_txn* txn;
        int result = now < 0 ? EIO : mdb_txn_begin(db->env_, nullptr, MDB_RDONLY, &txn);
        if (result == 0) {
            result = read_page(db, txn, buffers, reply, response, request.data.inbox, now);
            mdb_txn_abort(txn);
        }
        if (result != 0) {
            put_buff(buffers, reply);
            return {FS_BLOB_FAILED};
        }
        response.status = INBOX_RESPONSE_OK;
    }

    vec_grow_by(reply, marshal_inbox_response(reply->b, REQUEST_INBOX_GET, &response) + response.page_size);
    return {FS_BLOB_REPLY, reply};
}
