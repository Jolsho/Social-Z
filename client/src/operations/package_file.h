/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#pragma once

#include "content/package_file.h"
#include "filesystem/filesystem.h"

// Cache-first retrieval, then read only the package header and size table.
// Keep a zeroed destination alive until ready. On success it owns a pinned reader
// and descriptors; payload bytes remain in the file. Failure leaves it empty.
// Cancel retrieval through ContextID; once destination->file is set, cancel that
// filesystem session instead. ready runs after pending I/O and cleanup finish.
// A rejected close leaves its session open; ready receives its ID for retry.
int package_get_file(
    struct Client* cli, const Key* owner, const HashT* hash, const Key* key,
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
