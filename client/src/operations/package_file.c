/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "client.h"
#include "operations/package_file.h"
#include "operations/blob_file.h"
#include "codec/package.h"
#include <assert.h>
#include <stdlib.h>

typedef struct PackageFileLoad {
    PackageFile staging;
    PackageFile* destination;
    FileReadyCallback ready;
    void* context;
    Buffer buffer; // One pooled metadata scratch buffer; never contains the payload.
    uint32_t parsed;
    StorageResult result;
} PackageFileLoad;

static void finish_package_load(struct Client* cli, StorageID id, PackageFileLoad* load) {
    FileSession* file = &cli->fs.sessions[id];
    FileReadyCallback ready = load->ready;
    void* context = load->context;

    if (load->result == STORAGE_OK && file->result == STORAGE_OK) {
        *load->destination = load->staging;
    } else {
        free(load->staging.blobs);
        *load->destination = (PackageFile){0};
        file->result = load->result != STORAGE_OK ? load->result : file->result;
    }
    if (load->buffer.b) {
        buffer_pool_push(&cli->pool, load->buffer.b, load->buffer.cap);
    }

    // Restore the caller's callback before handing over the open file or failed close.
    file->on_ready = ready;
    file->context = context;
    free(load);
    ready(cli, id, context);
}

static void package_file_ready_callback(struct Client* cli, StorageID id, void* context) {
    PackageFileLoad* load = context;
    FileSession* file = &cli->fs.sessions[id];

    if (file->call == FILE_CLOSE || file->state == FS_FINISHED) {
        if (load->result == STORAGE_OK) {
            load->result = file->result == STORAGE_OK ? STORAGE_ERROR : file->result;
        }
        finish_package_load(cli, id, load);
        return;
    }
    if (file->result != STORAGE_OK) {
        load->result = file->result;
        filesystem_cancel(&cli->fs, id);
        return;
    }

    if (file->call == FILE_OPEN) {
        // Retrieval already authenticated the file. Keep its pin while indexing it.
        load->staging.file = id;
        load->destination->file = id; // Allows cancellation during metadata reads.
        size_t capacity = 8;
        load->buffer.b = buffer_pool_pop(&cli->pool, &capacity);
        load->buffer.cap = capacity;
        if (!load->buffer.b || file->size < 6) {
            load->result = STORAGE_ERROR;
            filesystem_cancel(&cli->fs, id);
            return;
        }
        load->buffer.size = 6; // version:u16, blob_count:u32
        filesystem_read(&cli->fs, id, 0, &load->buffer);
        return;
    }

    // Metadata reads request exact lengths; a short read cannot describe a complete package.
    uint64_t remaining = load->staging.blob_count - load->parsed;
    size_t expected = load->staging.blob_count
        ? (remaining < load->buffer.cap / 8 ? remaining : load->buffer.cap / 8) * 8
        : 6;
    int parsed = PACKAGE_ERR;
    if (load->buffer.size == expected) {
        if (!load->staging.blob_count) {
            parsed = parse_package_file_header(&load->staging, load->buffer.b, file->size);
        } else {
            uint32_t count = (uint32_t)(expected / 8);
            parsed = parse_package_file_sizes(
                &load->staging, load->parsed, load->buffer.b, count, file->size
            );
            load->parsed += count;
        }
    }
    if (parsed == PACKAGE_ERR) {
        load->result = STORAGE_ERROR;
        filesystem_cancel(&cli->fs, id);
    } else if (parsed == PACKAGE_DONE) {
        finish_package_load(cli, id, load);
    } else {
        remaining = load->staging.blob_count - load->parsed;
        load->buffer.size =
            (remaining < load->buffer.cap / 8 ? remaining : load->buffer.cap / 8) * 8;
        // Read complete size fields in bounded batches, skipping all payload bytes.
        filesystem_read(&cli->fs, id, 6 + (uint64_t)load->parsed * 8, &load->buffer);
    }
}

int package_get_file(
    struct Client* cli, const Key* owner, const HashT* hash, const Key* key,
    PackageFile* destination, FileReadyCallback ready, void* context, ContextID* id
) {
    assert(destination && !destination->file && !destination->blobs && ready);
    PackageFileLoad* load = calloc(1, sizeof(*load));
    if (!load) {
        return CLIENT_ERR;
    }
    load->destination = destination;
    load->ready = ready;
    load->context = context;

    int result = blob_get_file(cli, owner, hash, hash, key, package_file_ready_callback, load, id);
    if (result != CLIENT_OK) {
        free(load);
    }
    return result;
}

int package_file_read(
    struct Client* cli, const PackageFile* package, uint32_t blob, uint64_t offset,
    Buffer* buffer, FileReadyCallback ready, void* context
) {
    if (blob >= package->blob_count || offset > package->blobs[blob].size ||
        buffer->size > buffer->cap || cli->fs.sessions[package->file].state != FS_IDLE) {
        return CLIENT_ERR;
    }
    uint64_t remaining = package->blobs[blob].size - offset;
    if (buffer->size > remaining) {
        buffer->size = remaining;
    }

    FileSession* file = &cli->fs.sessions[package->file];
    file->on_ready = ready;
    file->context = context;
    filesystem_read(&cli->fs, package->file, package->blobs[blob].offset + offset, buffer);
    return CLIENT_OK;
}

void package_file_close(
    struct Client* cli, PackageFile* package, FileReadyCallback ready, void* context
) {
    StorageID id = package->file;
    assert(id && cli->fs.sessions[id].state == FS_IDLE);
    cli->fs.sessions[id].on_ready = ready;
    cli->fs.sessions[id].context = context;
    free(package->blobs);
    *package = (PackageFile){0};
    filesystem_close(&cli->fs, id);
}
