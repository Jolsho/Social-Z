/*
 * Copyright (c) 2026 Jolsho
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "sz_node/utils/db.h"
#include <assert.h>
#include <stdlib.h>
#include <memory.h>

LMDB* new_lmdb(const char* path, size_t map_size) {
    LMDB* db = calloc(1, sizeof(*db));
    if (!db) {
        return NULL;
    }
    if (mdb_env_create(&db->env_) != 0 ||
        (map_size && mdb_env_set_mapsize(db->env_, map_size) != 0) ||
        mdb_env_open(db->env_, path, 0, 0600) != 0) {
        goto failed;
    }

    MDB_txn* txn;
    if (mdb_txn_begin(db->env_, NULL, 0, &txn) != 0) {
        goto failed;
    }
    if (mdb_dbi_open(txn, NULL, 0, &db->dbi_) != 0) {
        mdb_txn_abort(txn);
        goto failed;
    }
    if (mdb_txn_commit(txn) == 0) {
        return db;
    }

failed:
    if (db->env_) {
        mdb_env_close(db->env_);
    }
    free(db);
    return NULL;
}

void close_lmdb(LMDB* db) {
    if (!db) {
        return;
    }
    mdb_dbi_close(db->env_, db->dbi_);
    mdb_env_close(db->env_);
    free(db);
}

MDB_txn* start_txn(LMDB* db) { 
    MDB_txn* tx;
    assert(mdb_txn_begin(db->env_, NULL, 0, &tx) == 0); 
    return tx;
}

MDB_txn* start_rd_txn(LMDB* db) { 
    MDB_txn* tx;
    assert(mdb_txn_begin(db->env_, NULL, MDB_RDONLY, &tx) == 0); 
    return tx;
}

void end_txn(LMDB* db, MDB_txn* trx, int rc) {
    if (rc == 0) 
        assert(mdb_txn_commit(trx) == 0);
    else 
        mdb_txn_abort(trx);
}

int put(LMDB* db,
    const uint8_t* key_data, size_t key_size, 
    const uint8_t* value_data, size_t value_size, 
    MDB_txn* trx
) {
    MDB_val key;
    key.mv_size = key_size;
    key.mv_data = (void*)key_data;

    MDB_val value;
    value.mv_size = value_size;
    value.mv_data = (void*)value_data;

    return mdb_put(trx, db->dbi_, &key, &value, 0);
}


int get(LMDB* db,
    const uint8_t* key_data, size_t key_size, 
    uint8_t** out, size_t* out_size,
    MDB_txn* trx
) {
    MDB_val key;
    key.mv_size = key_size;
    key.mv_data = (void*)key_data;

    MDB_val value;

    int rc = mdb_get(trx, db->dbi_, &key, &value);
    if (rc == 0) {
        *out = malloc(value.mv_size);
        *out_size = value.mv_size;
        memcpy(*out, value.mv_data, value.mv_size);
    }
    return rc;
}

int del(LMDB* db, const uint8_t* key_data, size_t key_size, MDB_txn* trx) {
    MDB_val key;
    key.mv_size = key_size;
    key.mv_data = (void*)key_data;
    return mdb_del(trx, db->dbi_, &key, NULL);
}

int exists(LMDB* db, const uint8_t* key_data, size_t key_size, MDB_txn* trx) {
    MDB_val key;
    key.mv_size = key_size;
    key.mv_data = (void*)key_data;
    MDB_val value;
    return mdb_get(trx, db->dbi_, &key, &value);
}
