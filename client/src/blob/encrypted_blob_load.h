/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#pragma once

#include "blob/blob_transfer.h"
#include "crypto/encrypted_blob_reader.h"
#include "sz_common/hash.h"

typedef struct EncryptedBlobLoad {
    BlobTransfer transfer;
    Key key;
    uint64_t total_size; // Zero until the first reply; retained while reader.remaining decreases.
    EncryptedBlobReader reader;
} EncryptedBlobLoad;

typedef struct BlobStream {
    BlobStreamHeader header;
    Hasher hash;
} BlobStream;

// The operation selects this consumer. It must copy any plaintext retained after the call.
typedef int (*PlaintextParser)(struct Client*, ContextID, const uint8_t*, size_t);

// Shared response processing for packages and feed pages; no destination is committed here.
// CLIENT_OK means more ciphertext is pending; CLIENT_PARSE_DONE requires hash and FINAL validation.
int encrypted_blob_read(struct Client* cli, ContextID id, EncryptedBlobLoad* load,
    uint8_t* bytes, uint64_t size, PlaintextParser consume);

// Read a continuous GET body and verify its ciphertext incrementally.
int encrypted_blob_read_stream(struct Client* cli, ContextID id, EncryptedBlobLoad* load,
    BlobStream* stream, const uint8_t* bytes, uint64_t size, PlaintextParser consume);

// Discard partial ciphertext, wipe stream/key state and scratch; completed cache entries remain.
void encrypted_blob_clear(struct Client* cli, ContextID id, EncryptedBlobLoad* load);
