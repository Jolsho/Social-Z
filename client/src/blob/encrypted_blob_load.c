/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "client.h"
#include "blob/encrypted_blob_load.h"
#include "networking/context.h"
#include "sz_client/limits.h"
#include <sodium.h>

void encrypted_blob_clear(struct Client* cli, ContextID id, EncryptedBlobLoad* load) {
    sodium_memzero(load, sizeof(*load));

    Buffer* scratch = &cli->net.recv_buffers[id];
    if (scratch->b) {
        // Scratch held plaintext and will be returned to the shared networking pool.
        sodium_memzero(scratch->b, scratch->cap);
    }
}

int encrypted_blob_read(
    struct Client* cli, ContextID id, EncryptedBlobLoad* load,
    const uint8_t* bytes, uint64_t size, PlaintextParser consume
) {
    if (!bytes || size > SIZE_MAX) {
        return CLIENT_ERR;
    }

    Buffer* scratch = &cli->net.recv_buffers[id];
    size_t length = (size_t)size;
    if (!load->total_size) {
        int result = read_blob_stream_header(&load->header, &bytes, &length);
        if (result != CLIENT_PARSE_DONE) {
            return result;
        }

        uint64_t total = load->header.size;
        uint64_t limit = load->max_size ? load->max_size : SZ_CIPHERTEXT_CACHE_BUDGET;
        if (total < ENCRYPTED_BLOB_HEADER_SIZE + ENCRYPTED_CHUNK_OVERHEAD || total > limit) {
            return CLIENT_ERR;
        }
        uint64_t capacity = CRYPT_RECORD_MAX + ENCRYPTED_CHUNK_OVERHEAD;
        if (capacity > total) {
            capacity = total;
        }
        if (buffer_ensure_min_cap(&cli->pool, scratch, capacity) != CLIENT_OK) {
            return CLIENT_ERR;
        }

        load->hash = new_hasher();
        load->total_size = total;
        load->reader.remaining = total;
    }

    if (length > load->reader.remaining) {
        return CLIENT_ERR;
    }
    hash_update(&load->hash, bytes, length);

    // A host read can contain several encrypted chunks or end partway through one.
    for (size_t offset = 0; offset < length;) {
        size_t consumed;
        int parsed = parse_encrypted_blob(
            &load->reader, &load->key, scratch, bytes + offset, length - offset, &consumed
        );
        if (parsed == ENCRYPTED_BLOB_ERR || !consumed) {
            return CLIENT_ERR;
        }
        offset += consumed;
        if (parsed != ENCRYPTED_BLOB_MORE &&
            consume(cli, id, scratch->b, scratch->size) != CLIENT_OK) {
            return CLIENT_ERR;
        }
    }

    if (load->reader.remaining) {
        return CLIENT_OK;
    }
    HashT actual = hash_finalize(&load->hash);
    return hash_is_equal(&actual, &load->header.hash) &&
        finish_encrypted_blob(&load->reader) == ENCRYPTED_BLOB_DONE ? CLIENT_PARSE_DONE : CLIENT_ERR;
}
