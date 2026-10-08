/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#pragma once

#include "networking/networker.h"
#include "filesystem/filesystem.h"

// Open cached plaintext by ciphertext hash, or fetch/decrypt into local storage on a miss.
// ready receives a readable, pinned FILE_OPEN session on success; the caller closes it.
// On error it receives the failed/closed session; a rejected close remains open for caller retry.
// Parsing DONE means ciphertext was verified; ready waits for writes, cache commit, and reopen.
// Cancel through client_cancel_request; completion waits for filesystem ownership to return.
int blob_get_file(
    struct Client* cli, const Key* owner, const HashT* label,
    const HashT* hash, const Key* key,
    FileReadyCallback ready, void* context, ContextID* id
);

int blob_file_handle_response(
    struct Client* cli, ContextID id, uint8_t* bytes,
    uint64_t size, uint64_t* consumed
);
CleanupResult blob_file_cleanup(struct Client* cli, ContextID id);
