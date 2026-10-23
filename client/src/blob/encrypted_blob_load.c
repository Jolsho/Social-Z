/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "client.h"
#include "blob/encrypted_blob_load.h"
#include "networking/context.h"
#include <sodium.h>

void encrypted_blob_clear(struct Client* cli, ContextID id, EncryptedBlobLoad* load) {
    blob_discard_partial(cli, id, &load->transfer);
    sodium_memzero(load, sizeof(*load));

    Buffer* scratch = &cli->net.recv_buffers[id];
    if (scratch->b) {
        // Scratch held plaintext and will be returned to the shared networking pool.
        sodium_memzero(scratch->b, scratch->cap);
    }
}

int encrypted_blob_read(
    struct Client* cli,
    ContextID id,
    EncryptedBlobLoad* load,
    uint8_t* bytes,
    uint64_t size,
    PlaintextParser consume
) {
    // Preserve original ciphertext; parse_blob verifies its hash when transfer completes.
    BlobSlice payload;
    int result = parse_blob(cli, id, &load->transfer, bytes, size, &payload);
    if (result != CLIENT_OK && result != CLIENT_PARSE_DONE) {
        return result;
    }

    Buffer* scratch = &cli->net.recv_buffers[id];
    if (!load->total_size) {
        load->reader.remaining = payload.total_size;
        load->total_size = payload.total_size;

        uint64_t capacity = CRYPT_RECORD_MAX + ENCRYPTED_CHUNK_OVERHEAD;
        if (capacity > payload.total_size) {
            capacity = payload.total_size;
        }
        if (buffer_ensure_min_cap(&cli->pool, scratch, capacity) != CLIENT_OK) {
            return CLIENT_ERR;
        }
    }

    // A reply can contain several encrypted chunks or end partway through one.
    for (size_t offset = 0; offset < payload.size;) {
        size_t consumed;
        int parsed = parse_encrypted_blob(
            &load->reader, &load->key, scratch,
            payload.bytes + offset, payload.size - offset, &consumed
        );
        if (parsed == ENCRYPTED_BLOB_ERR) {
            return CLIENT_ERR;
        }
        offset += consumed;

        // Only authenticated plaintext reaches the client-selected content consumer.
        if (parsed != ENCRYPTED_BLOB_MORE &&
            consume(cli, id, scratch->b, scratch->size) != CLIENT_OK) {
            return CLIENT_ERR;
        }
    }

    if (result == CLIENT_PARSE_DONE &&
        finish_encrypted_blob(&load->reader) != ENCRYPTED_BLOB_DONE) {
        return CLIENT_ERR;
    }
    // The operation still has to finish its content parser before publishing the result.
    return result;
}
