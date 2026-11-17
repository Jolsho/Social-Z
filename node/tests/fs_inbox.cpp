/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "inbox.h"
#include <cassert>
#include <cerrno>
#include <cstdlib>
#include <filesystem>
#include <string>

static constexpr uint64_t day = 24 * 60 * 60;
static constexpr Key alice{{1}}, bob{{2}}, carol{{3}}, drew{{4}};

static int append(InboxStore& inbox, BufferStore* buffers, const Key& owner,
                  const Key& sender, uint8_t nonce, uint64_t now) {
    InboxRecord record{
        .kind = INBOX_FEED_INVITATION,
        .contact_permission = {.giver = owner, .recipient = sender, .kind = PERMISSION_CONTACT},
        .invitation = {.sender = sender, .recipient = owner, .nonce = {{nonce}}, .expires_at = 3 * day},
    };
    MDB_txn* txn;
    assert(mdb_txn_begin(inbox.db->env_, nullptr, 0, &txn) == 0);
    int result = append_inbox_record(inbox, txn, buffers, owner, record, now);
    if (result != 0) {
        mdb_txn_abort(txn);
        return result;
    }
    return mdb_txn_commit(txn);
}

static void check_contact_limits(InboxStore& inbox, BufferStore* buffers) {
    inbox.limits = {.contact_bytes = 500};
    assert(append(inbox, buffers, alice, bob, 1, 1) == 0);
    assert(append(inbox, buffers, alice, bob, 2, 2) == ENOSPC);
    assert(append(inbox, buffers, alice, bob, 1, 2) == 0);

    inbox.limits = {.contact_messages = 1};
    assert(append(inbox, buffers, alice, bob, 2, 2) == ENOSPC);
    assert(append(inbox, buffers, alice, carol, 2, 2) == 0);
    assert(expire_inbox_blocks(inbox, buffers, day + 1) == 0);
    assert(append(inbox, buffers, alice, bob, 2, day + 1) == ENOSPC); // Same block expiry.
    assert(expire_inbox_blocks(inbox, buffers, day + 2) == 0);
    assert(append(inbox, buffers, alice, bob, 2, day + 2) == 0);
}

static void check_account_and_total_limits(InboxStore& inbox, BufferStore* buffers) {
    inbox.limits = {.account_bytes = 650, .total_bytes = 1200};
    assert(append(inbox, buffers, alice, bob, 1, 1) == 0);
    assert(append(inbox, buffers, alice, carol, 1, 1) == ENOSPC);
    assert(append(inbox, buffers, bob, carol, 1, 1) == 0);
    assert(append(inbox, buffers, carol, drew, 1, 1) == ENOSPC);
    assert(append(inbox, buffers, bob, carol, 1, 2) == 0); // Duplicate at capacity.

    const char* db_path;
    assert(mdb_env_get_path(inbox.db->env_, &db_path) == 0);
    std::string path(db_path);
    close_lmdb(inbox.db);
    inbox.db = new_lmdb(path.c_str(), 4 * 1024 * 1024);
    assert(inbox.db);
    assert(append(inbox, buffers, carol, drew, 1, 2) == ENOSPC);
    assert(expire_inbox_blocks(inbox, buffers, day + 1) == 0);
    assert(append(inbox, buffers, carol, drew, 1, day + 1) == 0);
}

static void check_expired_retries(InboxStore& inbox, BufferStore* buffers) {
    // Legacy bare hashes share this LMDB and can sort before the expiry keys.
    MDB_txn* txn;
    assert(mdb_txn_begin(inbox.db->env_, nullptr, 0, &txn) == 0);
    uint8_t legacy[HASH_SIZE]{'e'};
    assert(put(inbox.db, legacy, sizeof(legacy), nullptr, 0, txn) == 0);
    assert(mdb_txn_commit(txn) == 0);

    assert(append(inbox, buffers, alice, bob, 1, 1) == 0);
    assert(append(inbox, buffers, alice, bob, 1, day + 1) == 0);
    assert(expire_inbox_blocks(inbox, buffers, day + 1) == 0);
    inbox.limits = {.contact_messages = 1};
    assert(append(inbox, buffers, alice, bob, 1, day + 2) == 0);
    assert(append(inbox, buffers, alice, bob, 2, day + 2) == ENOSPC);
    assert(expire_inbox_blocks(inbox, buffers, 2 * day + 1) == 0);

    MDB_stat stats;
    assert(mdb_env_stat(inbox.db->env_, &stats) == 0);
    assert(stats.ms_entries == 2); // The legacy key and the last block ID remain.

    inbox.limits = {};
    for (uint8_t i = 3; i < 8; ++i) {
        assert(append(inbox, buffers, alice, bob, i, i * day) == 0);
    }
    assert(expire_inbox_blocks(inbox, buffers, 8 * day) == 0);
    assert(mdb_env_stat(inbox.db->env_, &stats) == 0 && stats.ms_entries > 2);
    assert(expire_inbox_blocks(inbox, buffers, 8 * day + 1) == 0);
    assert(mdb_env_stat(inbox.db->env_, &stats) == 0 && stats.ms_entries == 2);
}

int main() {
    char path[] = "/tmp/sz-fs-inbox-XXXXXX";
    assert(mkdtemp(path));
    BufferStore* buffers = new_buffer_store(nullptr);
    assert(buffers);

    size_t index = 0;
    for (auto check : {check_contact_limits, check_account_and_total_limits, check_expired_retries}) {
        auto dir = std::filesystem::path(path) / std::to_string(++index);
        assert(std::filesystem::create_directory(dir));
        InboxStore inbox{new_lmdb(dir.c_str(), 4 * 1024 * 1024)};
        assert(inbox.db);
        check(inbox, buffers);
        close_lmdb(inbox.db);
    }
    delete_buffer_store(buffers);
    std::filesystem::remove_all(path);
}
