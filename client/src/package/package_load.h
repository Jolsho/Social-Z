/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#pragma once

#include "package/package_file.h"
#include "filesystem/filesystem.h"
#include "networking/networker.h"

// Cache-first retrieval, then read only the package header and size table.
// Label addresses the node's copy. Ciphertext hash verifies it and keys the plaintext cache.
// Keep a zeroed destination alive until ready. On success it owns a pinned reader
// and descriptors; payload bytes remain in the file. Failure leaves it empty.
// The same ContextID remains valid through download, cache commit, and metadata reads.
// Cancel through client_cancel_request(); ready runs after pending I/O and cleanup finish.
// Destination remains empty until the complete package index is validated.
// An explicit remote miss reports STORAGE_NOT_FOUND through ready, after staging cleanup.
// A pending node fetch reports STORAGE_PENDING after the same cleanup; destination stays empty.
// That lookup is finished. Retry package_get_file after a stored update or later status check.
// Transport or invalid-response failures report STORAGE_ERROR, never absence.
// A rejected close leaves its session open; ready receives its ID for retry.
int package_get_file(
    struct Client* cli, const Key* owner, const HashT* label,
    const HashT* ciphertext_hash, const Key* key,
    PackageFile* destination, FileReadyCallback ready, void* context, ContextID* id
);

// Read a slice of one blob; buffer->size is the requested count, clipped at its end.
// The file must be idle. Only one read can be outstanding per package.
// The caller retains the buffer until ready, following filesystem ownership rules.
int package_file_read(
    struct Client* cli, const PackageFile* package, uint32_t blob, uint64_t offset,
    Buffer* buffer, FileReadyCallback ready, void* context
);

// Close an idle, fully loaded package: release descriptors now, unpin at completion.
// The caller handles a rejected close through the session ID supplied to ready.
void package_file_close(
    struct Client* cli, PackageFile* package, FileReadyCallback ready, void* context
);

int package_file_handle_response(
    struct Client* cli, ContextID id, uint8_t* bytes,
    uint64_t size, uint64_t* consumed
);
CleanupResult package_file_cleanup(struct Client* cli, ContextID id);
