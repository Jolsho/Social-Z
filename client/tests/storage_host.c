/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "sz_client/storage.h"

// Networking-only tests have no storage backend; requests are rejected without retaining anything.
int storage_open(struct Client* cli, StorageID id, StorageMode mode, const HashT* name) {
    (void)cli;
    (void)id;
    (void)mode;
    (void)name;
    return CLIENT_ERR;
}

int storage_read(struct Client* cli, StorageID id, uint64_t offset, struct Buffer* buffer) {
    (void)cli;
    (void)id;
    (void)offset;
    (void)buffer;
    return CLIENT_ERR;
}

int storage_write(struct Client* cli, StorageID id, struct Buffer* buffer) {
    (void)cli;
    (void)id;
    (void)buffer;
    return CLIENT_ERR;
}

int storage_seal(struct Client* cli, StorageID id) {
    (void)cli;
    (void)id;
    return CLIENT_ERR;
}

int storage_commit(struct Client* cli, StorageID id, const HashT* name) {
    (void)cli;
    (void)id;
    (void)name;
    return CLIENT_ERR;
}

int storage_close(struct Client* cli, StorageID id) {
    (void)cli;
    (void)id;
    return CLIENT_ERR;
}

int storage_remove(struct Client* cli, StorageID id, const HashT* name) {
    (void)cli;
    (void)id;
    (void)name;
    return CLIENT_ERR;
}
