/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#pragma once

#include "sz_client/client.h"
#include "sz_common/codec.h"

typedef struct BlobTransfer {
    uint64_t max_size; // Optional ciphertext limit, checked before allocation or cached reuse.
    bool active;
    HashT hash;
} BlobTransfer;

typedef struct BlobSlice {
    const uint8_t* bytes;
    size_t size;
    uint64_t total_size;
} BlobSlice;

// Assemble transfer chunks and verify the whole ciphertext hash before completing.
// Initial GET statuses return CLIENT_NOT_FOUND or CLIENT_PENDING without modifying cached blobs.
// Optional slice excludes transport headers; cached hits expose the whole stored blob.
// Read the slice only after CLIENT_OK or CLIENT_PARSE_DONE.
// Its bytes are borrowed for this call; consumers must copy anything they retain.
// Transfer is initialized and owned by the operation; no context fields are used for progress.
int parse_blob(struct Client* cli, ContextID id, BlobTransfer* transfer,
    uint8_t* bytes, uint64_t size, BlobSlice* slice);

// Discard only this context's partial transfer; completed cached blobs remain available.
void blob_discard_partial(struct Client* cli, ContextID id, BlobTransfer* transfer);
