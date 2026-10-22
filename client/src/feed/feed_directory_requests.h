/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#pragma once

#include "feed/feed_directory.h"
#include "networking/networker.h"

// Fixed owner-scoped slot: BLAKE3("sz/feed-directory"), excluding the terminator.
void feed_directory_label(HashT* label);

// Retrieve the logged-in owner's directory and decrypt it with data_key.
// Directory transfers are bounded to one 64 KiB plaintext snapshot.
// Keep destination alive and stable until completion/cancellation.
// Only verified ciphertext and a valid directory replace its previous owned entries.
int feed_directory_get(
    struct Client* cli, FeedDirectory* destination, ContextID* id
);

// Snapshot the directory, encrypt with data_key, and queue a signed PUT.
// Small directory snapshots fit one 64 KiB plaintext crypto chunk.
// Caller-owned entries may change after return; success is reported by the STORED reply.
int feed_directory_put(
    struct Client* cli, const FeedDirectory* directory, ContextID* id
);

int feed_directory_handle_response(
    struct Client* cli, ContextID id, uint8_t* bytes,
    uint64_t size, uint64_t* consumed
);
CleanupResult feed_directory_cleanup(struct Client* cli, ContextID id);
