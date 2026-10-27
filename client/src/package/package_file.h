/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#pragma once

#include "sz_client/storage.h"

typedef struct PackageFileBlob {
    uint64_t offset;
    uint64_t size;
} PackageFileBlob;

typedef struct PackageFile {
    int64_t created_at; // Available after the authenticated package header is loaded.
    StorageID file; // Open plaintext cache reader; keeps the complete package pinned.
    PackageFileBlob* blobs;
    uint32_t blob_count;
} PackageFile;
