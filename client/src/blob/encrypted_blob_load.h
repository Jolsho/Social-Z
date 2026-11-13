/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#pragma once

#include "blob/blob_transfer.h"
#include "crypto/encrypted_blob_reader.h"
#include "sz_common/hash.h"

typedef struct EncryptedBlobLoad {
    BlobStreamHeader header;
    Hasher hash;
    uint64_t max_size;
    Key key;
    uint64_t total_size; // Zero until the first reply; retained while reader.remaining decreases.
    EncryptedBlobReader reader;
} EncryptedBlobLoad;

// The operation selects this consumer. It must copy any plaintext retained after the call.
typedef int (*PlaintextParser)(struct Client*, ContextID, const uint8_t*, size_t);

// Stream authenticated plaintext into staging. The caller can commit it after CLIENT_PARSE_DONE.
int encrypted_blob_read(struct Client* cli, ContextID id, EncryptedBlobLoad* load,
    const uint8_t* bytes, uint64_t size, PlaintextParser consume);

// Wipe stream state and plaintext scratch.
void encrypted_blob_clear(struct Client* cli, ContextID id, EncryptedBlobLoad* load);
