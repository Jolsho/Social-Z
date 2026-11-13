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

static int read_ciphertext(
    struct Client* cli, ContextID id, EncryptedBlobLoad* load,
    BlobSlice payload, PlaintextParser consume
) {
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
        if (parsed == ENCRYPTED_BLOB_ERR || !consumed) {
            return CLIENT_ERR;
        }
        offset += consumed;

        // Only authenticated plaintext reaches the client-selected content consumer.
        if (parsed != ENCRYPTED_BLOB_MORE &&
            consume(cli, id, scratch->b, scratch->size) != CLIENT_OK) {
            return CLIENT_ERR;
        }
    }

    return CLIENT_OK;
}

int encrypted_blob_read(
    struct Client* cli, ContextID id, EncryptedBlobLoad* load,
    uint8_t* bytes, uint64_t size, PlaintextParser consume
) {
    BlobSlice payload;
    int result = parse_blob(cli, id, &load->transfer, bytes, size, &payload);
    if (result != CLIENT_OK && result != CLIENT_PARSE_DONE) {
        return result;
    }
    if (read_ciphertext(cli, id, load, payload, consume) != CLIENT_OK ||
        (result == CLIENT_PARSE_DONE &&
         finish_encrypted_blob(&load->reader) != ENCRYPTED_BLOB_DONE)) {
        return CLIENT_ERR;
    }
    return result;
}

int encrypted_blob_read_stream(
    struct Client* cli, ContextID id, EncryptedBlobLoad* load,
    BlobStream* stream, const uint8_t* bytes, uint64_t size, PlaintextParser consume
) {
    if (!bytes || size > SIZE_MAX) {
        return CLIENT_ERR;
    }
    size_t length = (size_t)size;
    if (!load->total_size) {
        int result = read_blob_stream_header(&stream->header, &bytes, &length);
        if (result != CLIENT_PARSE_DONE) {
            return result;
        }
        if (load->transfer.max_size && stream->header.size > load->transfer.max_size) {
            return CLIENT_ERR;
        }
        stream->hash = new_hasher();
    }

    // Page parsers stage plaintext until both the ciphertext hash and FINAL tag validate.
    BlobSlice payload = {bytes, length, stream->header.size};
    if (length > (load->total_size ? load->reader.remaining : payload.total_size) ||
        read_ciphertext(cli, id, load, payload, consume) != CLIENT_OK) {
        return CLIENT_ERR;
    }
    hash_update(&stream->hash, bytes, length);
    if (load->reader.remaining) {
        return CLIENT_OK;
    }
    HashT actual = hash_finalize(&stream->hash);
    return hash_is_equal(&actual, &stream->header.hash) &&
        finish_encrypted_blob(&load->reader) == ENCRYPTED_BLOB_DONE ? CLIENT_PARSE_DONE : CLIENT_ERR;
}
