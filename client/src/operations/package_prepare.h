/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#pragma once

#include "filesystem/filesystem.h"

/* Encrypt an already-marshaled plaintext package file into a new temporary file.
 * Source must be an idle, readable session. Borrow it exclusively until ready runs;
 * preparation temporarily uses its callback, then restores it and leaves the source open.
 * Key is borrowed only during this call. Neither complete file is allocated in memory.
 * CLIENT_OK means queued; id identifies the output session. Cancel through package_prepare_cancel()
 * so an outstanding source read returns the shared buffer before output cleanup.
 * On success, ready sees FILE_SEAL, STORAGE_OK, and a readable session whose name is
 * the complete ciphertext hash. It owns that session and must eventually close it.
 * On failure/cancellation, staging is closed before ready runs. An immediately rejected
 * close leaves the session idle for the caller to retry; inspect its state/result.
 * ready/context become the session's callback after preparation, including later reads/close.
 * This does not publish plaintext to the cache or submit a network request.
 */
int package_prepare(
    struct Client* cli, StorageID source, const Key* key,
    FileReadyCallback ready, void* context, StorageID* id
);

// Wait for the current read/write/open/seal, discard output, and return the borrowed source.
int package_prepare_cancel(struct Client* cli, StorageID id);
