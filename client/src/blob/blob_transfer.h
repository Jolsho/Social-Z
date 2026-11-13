/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#pragma once

#include "sz_client/client.h"
#include "sz_common/codec.h"
#include "sz_common/requests/requests.h"

typedef struct BlobStreamHeader {
    uint8_t bytes[BLOB_GET_HEADER_SIZE];
    size_t received;
    HashT hash;
    uint64_t size;
} BlobStreamHeader;

// Advance the input past the header. CLIENT_OK means the header is still incomplete.
int read_blob_stream_header(BlobStreamHeader* header, const uint8_t** bytes, size_t* size);

typedef struct BlobTransfer {
    BlobStreamHeader header;
    bool active;
} BlobTransfer;

// Assemble ciphertext and verify its whole hash before marking the cache entry complete.
int parse_blob(struct Client* cli, ContextID id, BlobTransfer* transfer,
    const uint8_t* bytes, uint64_t size);

// Discard only this context's partial transfer; completed cached blobs remain available.
void blob_discard_partial(struct Client* cli, ContextID id, BlobTransfer* transfer);
