/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#pragma once
#include "sz_node/fs.h"
#include "sz_common/buffers.h"
#include "sz_common/hash.h"
#include "sz_common/requests/requests.h"
#include <array>
#include <chrono>
#include <optional>
#include <string>
#include <sys/types.h>
#include <unordered_map>

struct LocalAccounts;
struct LMDB;

using BlobSessionID = uint32_t; // Actor in the upper bits, actor-local ConnID below.

struct BlobSession {
    RequestKind kind;
    int fd = -1;
    Vec* read_ahead = nullptr;
    bool read_failed = false;
    std::optional<HashT> voucher_hash;
    std::optional<FSVoucherID> voucher_write;
    bool voucher_canceled = false;
    std::array<char, 2 * HASH_SIZE + 1> locator;
    std::string staging_path;
    HashT hash;
    Hasher hasher;
    uint64_t size, transferred = 0;
    dev_t device;
    ino_t inode;
    std::chrono::steady_clock::time_point deadline;

    BlobSession() = default;
    BlobSession(const BlobSession&) = delete;
    BlobSession& operator=(const BlobSession&) = delete;
    ~BlobSession();
};

struct BlobStore {
    std::string root;
    Key peer_key{};
    int dir_fd = -1;
    size_t session_limit = 0;
    uint64_t byte_limit = 0;
    uint64_t max_put_bytes = 8ULL * 1024 * 1024 * 1024;
    uint64_t stored_bytes = 0;
    uint64_t reserved_bytes = 0;
    std::unordered_map<BlobSessionID, BlobSession> sessions;

    BlobStore() = default;
    BlobStore(const BlobStore&) = delete;
    BlobStore& operator=(const BlobStore&) = delete;
    ~BlobStore();
};

struct BlobReply {
    FSBlobMessage code;
    Vec* body = nullptr;
};

bool open_blob_store(BlobStore& store, const std::string& root,
                     size_t session_limit, uint64_t byte_limit, uint64_t max_put_bytes);
void prefetch_blob_reads(BlobStore& store, BufferStore* buffers);
void mark_revoked_voucher_writes(BlobStore& store, LMDB* db, const Key& owner);
void expire_blobs(BlobStore& store, BufferStore* buffers, MsgBuffer* outgoing);

// The actor takes ownership of the reply buffer.
std::optional<BlobReply> handle_blob_message(
    BlobStore& store, const LocalAccounts& locals, LMDB* db,
    BufferStore* buffers, Msg& msg);
