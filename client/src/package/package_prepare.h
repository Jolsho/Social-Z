/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#pragma once

#include "filesystem/filesystem.h"

/* Encrypt an already-marshaled plaintext package file into a new temporary file.
 * Source must be an idle, sealed temporary plaintext session. Borrow it exclusively.
 * After sealing ciphertext, close the source to discard plaintext before reporting success.
 * A submitted source close consumes its session, even if removal reports an error.
 * Earlier failure or rejected source close restores its callback and leaves it open.
 * Key is borrowed only during this call. Neither complete file is allocated in memory.
 * CLIENT_OK means queued; id identifies the output session. Cancel through package_prepare_cancel()
 * so an outstanding source read returns the shared buffer before output cleanup.
 * On success, ready sees FILE_SEAL, STORAGE_OK, and a readable session whose name is
 * the complete ciphertext hash. It owns that session and must eventually close it.
 * On failure/cancellation, staging is closed before ready runs. An immediately rejected
 * close leaves the session idle for the caller to retry; inspect its state/result.
 * ready/context become the session's callback after preparation, including later reads/close.
 * No plaintext cache entry or network request is created. Later reads use package_get_file().
 */
int package_prepare(
    struct Client* cli, StorageID source, const Key* key,
    FileReadyCallback ready, void* context, StorageID* id
);

// Wait for pending I/O before discarding ciphertext. An already submitted source close still completes.
int package_prepare_cancel(struct Client* cli, StorageID id);
