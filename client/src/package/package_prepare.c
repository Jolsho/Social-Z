/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "client.h"
#include "package/package_prepare.h"
#include "crypto/encrypted_blob.h"
#include "sz_client/limits.h"
#include "sz_common/hash.h"
#include <stdlib.h>
#include <sodium.h>

typedef struct PackagePreparation {
    StorageID source, output;
    FileReadyCallback source_ready;
    void* source_context;
    uint64_t plaintext_size, offset;

    BlobCrypt encryption;
    Hasher hasher;
    Buffer buffer; // Shared by source reads and output writes; only one is pending at a time.
    uint64_t expected_size;
    bool final, canceled;
    bool source_closed; // Closing after encryption discards the temporary plaintext.
    StorageResult result;
    FileReadyCallback ready;
    void* context;
} PackagePreparation;

static void finish_preparation(struct Client* cli, PackagePreparation* preparation);

// Discard the plaintext source before handing the sealed ciphertext to its owner.
static void plaintext_closed_callback(struct Client* cli, StorageID id, void* context) {
    PackagePreparation* preparation = context;
    FileSession* source = &cli->fs.sessions[id];
    preparation->source_closed = source->state == FS_FINISHED;
    preparation->result = source->result;

    if (!preparation->canceled && source->result == STORAGE_OK) {
        finish_preparation(cli, preparation);
    } else {
        filesystem_close(&cli->fs, preparation->output);
    }
}

static void release_preparation(struct Client* cli, PackagePreparation* preparation) {
    if (preparation->buffer.b) {
        sodium_memzero(preparation->buffer.b, preparation->buffer.cap);
        buffer_pool_push(&cli->pool, preparation->buffer.b, preparation->buffer.cap);
    }
    sodium_memzero(preparation, sizeof(*preparation));
    free(preparation);
}

// Read completion returns ownership before we encrypt and hand the same buffer to output.
static void plaintext_read_callback(struct Client* cli, StorageID id, void* context) {
    PackagePreparation* preparation = context;
    FileSession* source = &cli->fs.sessions[id];
    assert(source->call == FILE_READ);
    uint64_t requested = preparation->plaintext_size - preparation->offset;
    if (requested > CRYPT_RECORD_MAX) {
        requested = CRYPT_RECORD_MAX;
    }

    if (preparation->canceled || source->result != STORAGE_OK ||
        preparation->buffer.size != requested) {
        preparation->result = source->result == STORAGE_OK ? STORAGE_ERROR : source->result;
        filesystem_close(&cli->fs, preparation->output);
        return;
    }

    preparation->offset += preparation->buffer.size;
    preparation->final = preparation->offset == preparation->plaintext_size;
    if (encrypt_blob_chunk(
            &preparation->encryption, &preparation->buffer, preparation->final
        ) != 0) {
        preparation->result = STORAGE_ERROR;
        filesystem_close(&cli->fs, preparation->output);
        return;
    }

    hash_update(&preparation->hasher, preparation->buffer.b, preparation->buffer.size);
    filesystem_write(&cli->fs, preparation->output, &preparation->buffer);
}

// Output completions alternate writes with source reads, then seal the final ciphertext.
static void ciphertext_file_ready_callback(struct Client* cli, StorageID id, void* context) {
    PackagePreparation* preparation = context;
    FileSession* session = &cli->fs.sessions[id];

    if (session->call == FILE_CLOSE ||
        (session->call == FILE_OPEN && session->result != STORAGE_OK)) {
        goto finished;
    }
    if (preparation->canceled || session->result != STORAGE_OK) {
        goto failed;
    }

    switch (session->call) {
        case FILE_OPEN:
            // The envelope header was initialized before opening the temporary file.
            hash_update(&preparation->hasher, preparation->buffer.b, preparation->buffer.size);
            filesystem_write(&cli->fs, id, &preparation->buffer);
            return;

        case FILE_WRITE:
            if (preparation->final) {
                session->name = hash_finalize(&preparation->hasher);
                filesystem_seal(&cli->fs, id);
            } else {
                uint64_t take = preparation->plaintext_size - preparation->offset;
                preparation->buffer.size = take > CRYPT_RECORD_MAX
                    ? CRYPT_RECORD_MAX : (uint32_t)take;
                filesystem_read(
                    &cli->fs, preparation->source, preparation->offset, &preparation->buffer
                );
            }
            return;

        case FILE_SEAL:
            if (session->size != preparation->expected_size) {
                goto failed;
            }
            // Retain only ciphertext during upload; later reads use normal package retrieval.
            cli->fs.sessions[preparation->source].on_ready = plaintext_closed_callback;
            filesystem_close(&cli->fs, preparation->source);
            return;

        default:
            assert(!"Unexpected package preparation completion");
            goto failed;
    }

failed:
    preparation->result = session->result == STORAGE_OK ? STORAGE_ERROR : session->result;
    filesystem_close(&cli->fs, id);
    return;

finished:
    finish_preparation(cli, preparation);
}

static void finish_preparation(struct Client* cli, PackagePreparation* preparation) {
    StorageID id = preparation->output;
    FileSession* session = &cli->fs.sessions[id];

    // Earlier failures return the source; successful source close releases its session.
    FileSession* source = &cli->fs.sessions[preparation->source];
    if (!preparation->source_closed) {
        source->on_ready = preparation->source_ready;
        source->context = preparation->source_context;
        source->buffer = NULL;
    }

    FileReadyCallback ready = preparation->ready;
    void* owner = preparation->context;
    session->canceled = preparation->canceled;
    if (preparation->canceled) {
        session->result = STORAGE_ERROR;
    } else if (preparation->result != STORAGE_OK) {
        session->result = preparation->result;
    }

    session->on_ready = ready;
    session->context = owner;
    session->buffer = NULL;
    release_preparation(cli, preparation);
    ready(cli, id, owner);
}

int package_prepare(
    struct Client* cli, StorageID source, const Key* key,
    FileReadyCallback ready, void* context, StorageID* id
) {
    if (!cli || !source || source >= FS_SESSION_CAP || !key || !ready || !id) {
        return CLIENT_ERR;
    }
    FileSession* input = &cli->fs.sessions[source];
    if (input->state != FS_IDLE || input->mode != STORAGE_CREATE ||
        !input->readable || input->canceled ||
        input->size > SZ_PACKAGE_CIPHERTEXT_MAX) {
        return CLIENT_ERR;
    }
    size_t size = encrypted_blob_size((size_t)input->size);
    if (!size || size > SZ_PACKAGE_CIPHERTEXT_MAX) {
        return CLIENT_ERR;
    }

    PackagePreparation* preparation = calloc(1, sizeof(*preparation));
    if (!preparation) {
        return CLIENT_ERR;
    }
    size_t capacity = CRYPT_RECORD_MAX + ENCRYPTED_CHUNK_OVERHEAD;
    preparation->buffer.b = buffer_pool_pop(&cli->pool, &capacity);
    preparation->buffer.cap = (uint32_t)capacity;
    if (!preparation->buffer.b ||
        encrypt_blob_header(&preparation->encryption, preparation->buffer.b, key) != 0) {
        release_preparation(cli, preparation);
        return CLIENT_ERR;
    }

    preparation->source = source;
    preparation->source_ready = input->on_ready;
    preparation->source_context = input->context;
    preparation->plaintext_size = input->size;
    preparation->buffer.size = ENCRYPTED_BLOB_HEADER_SIZE;
    preparation->expected_size = size;
    preparation->hasher = new_hasher();
    preparation->ready = ready;
    preparation->context = context;
    StorageID file = filesystem_open(
        &cli->fs, STORAGE_CREATE, NULL, ciphertext_file_ready_callback, preparation
    );
    if (!file) {
        release_preparation(cli, preparation);
        return CLIENT_CONN_BUSY;
    }

    preparation->output = file;
    input->on_ready = plaintext_read_callback;
    input->context = preparation;
    *id = file;
    return CLIENT_OK;
}

int package_prepare_cancel(struct Client* cli, StorageID id) {
    if (!cli || !id || id >= FS_SESSION_CAP ||
        cli->fs.sessions[id].on_ready != ciphertext_file_ready_callback) {
        return CLIENT_INVALID_ID;
    }
    PackagePreparation* preparation = cli->fs.sessions[id].context;
    preparation->canceled = true;
    return CLIENT_OK;
}
