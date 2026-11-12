/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "accounts.h"
#include "sz_common/requests/requests.h"
#include "sz_node/utils/path.hpp"
#include <lmdb.h>
#include <memory>

struct AccountRegistry {
    MDB_env* env = nullptr;
    MDB_dbi by_name;
    MDB_dbi by_key;

    ~AccountRegistry() {
        if (env) {
            mdb_env_close(env);
        }
    }
};

static bool open_accounts(AccountRegistry& accounts, const std::filesystem::path& data_dir) {
    auto path = data_dir / "fs" / "accounts";
    std::error_code error;
    std::filesystem::create_directories(path, error);
    if (error || mdb_env_create(&accounts.env) != 0 ||
        mdb_env_set_maxdbs(accounts.env, 2) != 0 ||
        mdb_env_set_mapsize(accounts.env, 16 * 1024 * 1024) != 0 ||
        mdb_env_open(accounts.env, path.c_str(), 0, 0600) != 0) {
        return false;
    }

    MDB_txn* tx;
    if (mdb_txn_begin(accounts.env, nullptr, 0, &tx) != 0) {
        return false;
    }
    if (mdb_dbi_open(tx, "by_username", MDB_CREATE, &accounts.by_name) != 0 ||
        mdb_dbi_open(tx, "by_key", MDB_CREATE, &accounts.by_key) != 0) {
        mdb_txn_abort(tx);
        return false;
    }
    return mdb_txn_commit(tx) == 0;
}

bool load_accounts(LocalAccounts& locals, const std::filesystem::path& data_dir) {
    AccountRegistry accounts;
    if (!open_accounts(accounts, data_dir)) {
        return false;
    }

    MDB_txn* tx;
    if (mdb_txn_begin(accounts.env, nullptr, MDB_RDONLY, &tx) != 0) {
        return false;
    }
    std::unique_ptr<MDB_txn, decltype(&mdb_txn_abort)> transaction(tx, mdb_txn_abort);
    MDB_stat names;
    MDB_cursor* cursor;
    if (mdb_stat(tx, accounts.by_name, &names) != 0 ||
        mdb_cursor_open(tx, accounts.by_key, &cursor) != 0) {
        return false;
    }
    std::unique_ptr<MDB_cursor, decltype(&mdb_cursor_close)> entries(cursor, mdb_cursor_close);

    LocalAccounts loaded;
    MDB_val owner, name;
    int result = mdb_cursor_get(cursor, &owner, &name, MDB_FIRST);
    while (result == 0) {
        if (owner.mv_size != KEY_SIZE || !name.mv_size || name.mv_size > ACCOUNT_USERNAME_MAX) {
            return false;
        }
        MDB_val indexed_key;
        if (mdb_get(tx, accounts.by_name, &name, &indexed_key) != 0 ||
            indexed_key.mv_size != KEY_SIZE ||
            memcmp(owner.mv_data, indexed_key.mv_data, KEY_SIZE) != 0) {
            return false;
        }

        Key key;
        memcpy(key.b, owner.mv_data, KEY_SIZE);
        std::string username(static_cast<const char*>(name.mv_data), name.mv_size);
        loaded.by_username.emplace(username, key);
        loaded.by_key.emplace(key, std::move(username));
        result = mdb_cursor_get(cursor, &owner, &name, MDB_NEXT);
    }
    if (result != MDB_NOTFOUND || loaded.by_key.size() != names.ms_entries) {
        return false;
    }
    locals = std::move(loaded);
    return true;
}

FSAccountEnrollResult fs_enroll_account(const char* data_dir, const char* username, const Key* key) {
    size_t size = account_username_size(username);
    if (!size || !key) {
        return FS_ACCOUNT_ERROR;
    }
    try {
        AccountRegistry accounts;
        if (!open_accounts(accounts, data_dir ? std::filesystem::path(data_dir) : PATHS.data_dir)) {
            return FS_ACCOUNT_ERROR;
        }
        MDB_txn* tx;
        if (mdb_txn_begin(accounts.env, nullptr, 0, &tx) != 0) {
            return FS_ACCOUNT_ERROR;
        }

        // A name and a key can each be enrolled once. Commit the two mappings together.
        MDB_val name{size, const_cast<char*>(username)};
        MDB_val owner{KEY_SIZE, const_cast<uint8_t*>(key->b)};
        int result = mdb_put(tx, accounts.by_name, &name, &owner, MDB_NOOVERWRITE);
        if (result == 0) {
            result = mdb_put(tx, accounts.by_key, &owner, &name, MDB_NOOVERWRITE);
        }
        if (result != 0) {
            mdb_txn_abort(tx);
            return result == MDB_KEYEXIST ? FS_ACCOUNT_EXISTS : FS_ACCOUNT_ERROR;
        }
        return mdb_txn_commit(tx) == 0 ? FS_ACCOUNT_ENROLLED : FS_ACCOUNT_ERROR;
    } catch (const std::exception&) {
        return FS_ACCOUNT_ERROR;
    }
}
