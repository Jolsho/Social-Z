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
#include <span>

static constexpr size_t OWNER_PREFIX_SIZE = 1 + KEY_SIZE;
static constexpr uint32_t BLOCK_BYTES = 64 * 1024;
static constexpr uint64_t RETENTION = 24 * 60 * 60;
static constexpr uint64_t CONTACT_BYTES = 1024 * 1024;
static constexpr uint64_t ACCOUNT_BYTES = 16 * 1024 * 1024;
static constexpr uint64_t TOTAL_BYTES = 64 * 1024 * 1024;
static constexpr uint64_t CONTACT_MESSAGES = 4096;
static constexpr size_t BLOCK_ID_BYTES = sizeof(uint64_t);
static constexpr size_t EXPIRY_KEY_BYTES = OWNER_PREFIX_SIZE + sizeof(uint64_t) + BLOCK_ID_BYTES;
static constexpr size_t BLOCK_OVERHEAD =
    INBOX_BLOCK_HEADER_SIZE + OWNER_PREFIX_SIZE + BLOCK_ID_BYTES + EXPIRY_KEY_BYTES;
static constexpr size_t MESSAGE_OVERHEAD = OWNER_PREFIX_SIZE + HASH_SIZE + BLOCK_ID_BYTES;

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

// Expiry keys sort by deadline across all inboxes. Their suffix identifies the block.
static auto expiry_key(const Key& owner, const InboxBlockHeader& block) {
    std::array<uint8_t, EXPIRY_KEY_BYTES> key{'e'};
    uint64_t expiry = htobe64(block.expires_at), id = htobe64(block.id);
    memcpy(key.data() + 1, &expiry, sizeof(expiry));
    memcpy(key.data() + 1 + sizeof(expiry), owner.b, KEY_SIZE);
    memcpy(key.data() + key.size() - sizeof(id), &id, sizeof(id));
    return key;
}

struct InboxUsage {
    uint64_t bytes;
    uint64_t messages;
};

// 'q', 'q' || owner, and 'q' || owner || sender store the three quota counters.
static int change_usage(LMDB* db, MDB_txn* txn, std::span<uint8_t> scope,
                         InboxUsage amount, InboxUsage limit, bool adding) {
    MDB_val key{scope.size(), scope.data()}, value;
    int result = mdb_get(txn, db->dbi_, &key, &value);
    InboxUsage used{};
    if (result == 0) {
        if (value.mv_size != sizeof(used)) {
            return MDB_CORRUPTED;
        }
        memcpy(&used, value.mv_data, sizeof(used));
        used = {be64toh(used.bytes), be64toh(used.messages)};
    } else if (result != MDB_NOTFOUND) {
        return result;
    }

    if (adding) {
        if (used.bytes > limit.bytes || amount.bytes > limit.bytes - used.bytes ||
            used.messages > limit.messages || amount.messages > limit.messages - used.messages) {
            return ENOSPC;
        }
        used = {used.bytes + amount.bytes, used.messages + amount.messages};
    } else {
        if (amount.bytes > used.bytes || amount.messages > used.messages) {
            return MDB_CORRUPTED;
        }
        used = {used.bytes - amount.bytes, used.messages - amount.messages};
        if (!used.bytes && !used.messages) {
            return del(db, scope.data(), scope.size(), txn);
        }
    }

    used = {htobe64(used.bytes), htobe64(used.messages)};
    return put(db, scope.data(), scope.size(), reinterpret_cast<const uint8_t*>(&used), sizeof(used), txn);
}

static int change_contact_usage(const InboxStore& inbox, MDB_txn* txn, const Key& owner,
                                 const Key& sender, uint64_t bytes, bool adding) {
    std::array<uint8_t, 1 + 2 * KEY_SIZE> scope{'q'};
    memcpy(scope.data() + 1, owner.b, KEY_SIZE);
    memcpy(scope.data() + OWNER_PREFIX_SIZE, sender.b, KEY_SIZE);
    const auto& limits = inbox.limits;
    InboxUsage limit{limits.contact_bytes ? limits.contact_bytes : CONTACT_BYTES,
                     limits.contact_messages ? limits.contact_messages : CONTACT_MESSAGES};
    return change_usage(inbox.db, txn, scope, {bytes, 1}, limit, adding);
}

static int change_inbox_usage(const InboxStore& inbox, MDB_txn* txn, const Key& owner,
                               uint64_t bytes, bool adding) {
    std::array<uint8_t, OWNER_PREFIX_SIZE> scope{'q'};
    memcpy(scope.data() + 1, owner.b, KEY_SIZE);
    const auto& limits = inbox.limits;
    uint64_t account = limits.account_bytes ? limits.account_bytes : ACCOUNT_BYTES;
    uint64_t total = limits.total_bytes ? limits.total_bytes : TOTAL_BYTES;
    int result = change_usage(inbox.db, txn, scope, {bytes, 0}, {account, 0}, adding);
    if (result == 0) {
        result = change_usage(inbox.db, txn, std::span(scope).first(1), {bytes, 0}, {total, 0}, adding);
    }
    return result;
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

int append_inbox_record(const InboxStore& inbox, MDB_txn* txn, BufferStore* buffers,
                        const Key& owner, const InboxRecord& record, uint64_t now) {
    LMDB* db = inbox.db;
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

    // LMDB values can move after the quota writes. The page now owns the old bytes.
    uint64_t message_bytes = size + MESSAGE_OVERHEAD;
    result = change_contact_usage(inbox, txn, owner, record.contact_permission.recipient, message_bytes, true);
    if (result == 0) {
        result = change_inbox_usage(inbox, txn, owner, message_bytes + (rollover ? BLOCK_OVERHEAD : 0), true);
    }
    if (result != 0) {
        put_buff(buffers, page);
        return result;
    }

    uint64_t old_expiry = block.expires_at;
    auto old_deadline = expiry_key(owner, block);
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
    const uint8_t* encoded_id = id.data() + OWNER_PREFIX_SIZE;
    result = put(db, index.data(), index.size(), encoded_id, BLOCK_ID_BYTES, txn);
    if (result == 0 && rollover) {
        result = put(db, counter.data(), OWNER_PREFIX_SIZE, encoded_id, BLOCK_ID_BYTES, txn);
    } else if (result == 0 && old_expiry != block.expires_at) {
        result = del(db, old_deadline.data(), old_deadline.size(), txn);
    }
    if (result == 0 && (rollover || old_expiry != block.expires_at)) {
        auto deadline = expiry_key(owner, block);
        result = put(db, deadline.data(), deadline.size(), nullptr, 0, txn);
    }
    return result;
}

static int reclaim_block(const InboxStore& inbox, MDB_txn* txn, BufferStore* buffers,
                          const std::array<uint8_t, EXPIRY_KEY_BYTES>& deadline) {
    LMDB* db = inbox.db;
    uint64_t id, expiry;
    Key owner;
    memcpy(&expiry, deadline.data() + 1, sizeof(expiry));
    memcpy(owner.b, deadline.data() + 1 + sizeof(expiry), KEY_SIZE);
    memcpy(&id, deadline.data() + deadline.size() - sizeof(id), sizeof(id));
    auto block_id = block_key(owner, be64toh(id));
    MDB_val key{block_id.size(), block_id.data()}, value;
    int result = mdb_get(txn, db->dbi_, &key, &value);
    if (result != 0) {
        return result;
    }

    InboxBlockHeader block;
    if (read_block(block, value) || block.id != be64toh(id) || block.expires_at != be64toh(expiry)) {
        return MDB_CORRUPTED;
    }
    Vec* page = grab_buff(buffers, block.payload_size);
    if (!page) {
        return ENOMEM;
    }
    memcpy(page->b, static_cast<const uint8_t*>(value.mv_data) + INBOX_BLOCK_HEADER_SIZE,
           block.payload_size);

    const uint8_t* bytes = page->b;
    size_t remaining = block.payload_size;
    uint64_t charged = BLOCK_OVERHEAD;
    while (remaining && result == 0) {
        InboxRecord record;
        int size = parse_inbox_record(&record, bytes, remaining);
        if (size <= 0) {
            result = MDB_CORRUPTED;
            break;
        }

        auto index = message_key(owner, hash_inbox_record(&record));
        key = {index.size(), index.data()};
        result = mdb_get(txn, db->dbi_, &key, &value);
        if (result == MDB_NOTFOUND) {
            result = 0;
        } else if (result == 0) {
            if (value.mv_size != sizeof(id)) {
                result = MDB_CORRUPTED;
            } else if (memcmp(value.mv_data, &id, sizeof(id)) == 0) {
                // A retry may already have moved this hash to a newer block.
                result = del(db, index.data(), index.size(), txn);
            }
        }

        uint64_t message_bytes = size + MESSAGE_OVERHEAD;
        if (result == 0) {
            result = change_contact_usage(inbox, txn, owner, record.contact_permission.recipient,
                                          message_bytes, false);
        }
        charged += message_bytes;
        bytes += size;
        remaining -= size;
    }
    put_buff(buffers, page);

    if (result == 0) {
        result = change_inbox_usage(inbox, txn, owner, charged, false);
    }
    if (result == 0) {
        result = del(db, block_id.data(), block_id.size(), txn);
    }
    if (result == 0) {
        result = del(db, deadline.data(), deadline.size(), txn);
    }
    return result;
}

int expire_inbox_blocks(const InboxStore& inbox, BufferStore* buffers, uint64_t now) {
    constexpr size_t sweep_limit = 4;
    LMDB* db = inbox.db;
    MDB_txn* txn;
    int result = mdb_txn_begin(db->env_, nullptr, 0, &txn);
    if (result != 0) {
        return result;
    }

    MDB_cursor* cursor;
    result = mdb_cursor_open(txn, db->dbi_, &cursor);
    std::array<std::array<uint8_t, EXPIRY_KEY_BYTES>, sweep_limit> deadlines;
    size_t expired = 0;
    if (result == 0) {
        uint8_t prefix = 'e';
        MDB_val key{1, &prefix}, value;
        result = mdb_cursor_get(cursor, &key, &value, MDB_SET_RANGE);
        while (result == 0 && static_cast<const uint8_t*>(key.mv_data)[0] == prefix) {
            const auto* bytes = static_cast<const uint8_t*>(key.mv_data);
            uint64_t expiry;
            if (key.mv_size >= 1 + sizeof(expiry)) {
                memcpy(&expiry, bytes + 1, sizeof(expiry));
                if (be64toh(expiry) > now) {
                    break;
                }
            }
            // Old storage also has bare hash keys, which can share the first byte.
            if (key.mv_size == EXPIRY_KEY_BYTES) {
                memcpy(deadlines[expired++].data(), bytes, EXPIRY_KEY_BYTES);
                if (expired == deadlines.size()) {
                    break;
                }
            }
            result = mdb_cursor_get(cursor, &key, &value, MDB_NEXT);
        }
        mdb_cursor_close(cursor);
    }
    if (result == MDB_NOTFOUND) {
        result = 0;
    }
    for (size_t i = 0; i < expired && result == 0; ++i) {
        result = reclaim_block(inbox, txn, buffers, deadlines[i]);
    }
    if (result == 0 && expired != 0) {
        return mdb_txn_commit(txn);
    }
    mdb_txn_abort(txn);
    return result;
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

BlobReply get_inbox_page(const InboxStore& inbox, const LocalAccounts& accounts, BufferStore* buffers,
                         const Msg& msg) {
    LMDB* db = inbox.db;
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
