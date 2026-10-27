/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#pragma once

#include "package/package.h"
#include "package/package_file.h"

#define PACKAGE_ERR -1
#define PACKAGE_MORE 0
#define PACKAGE_DONE 2
#define PACKAGE_HEADER_SIZE 14

// V1 plaintext: version:u16, count:u32, created_at:i64, all sizes:u64, then payloads in order.
// Integers are big-endian; count is nonzero and empty blobs are allowed.
// Header input is exactly PACKAGE_HEADER_SIZE bytes; creation time is signed UTC seconds.
// Start with zeroed metadata; header allocates descriptors but no payload buffer.
int parse_package_file_header(
    PackageFile* package, const uint8_t* bytes, uint64_t file_size
);

// Input contains count complete u64 sizes, starting at the next descriptor index.
// Reject lengths outside the file and require the last blob to end exactly at EOF.
int parse_package_file_sizes(
    PackageFile* package, uint32_t first, const uint8_t* bytes,
    uint32_t count, uint64_t file_size
);

typedef struct PackageMarshaler {
    size_t offset;       // Bytes emitted across the complete wire package.
    uint32_t blob_index; // Current payload; unused while writing the size table.
    size_t blob_offset;  // Bytes emitted within that payload.
} PackageMarshaler;

/* Start with a zeroed marshaler and keep the Package unchanged until DONE.
 * Fill a caller-owned output chunk without allocation; return MORE, DONE, or ERR.
 * Output must not overlap the package storage or marshaler.
 * Invalid input leaves output, written, and progress unchanged.
 */
int marshal_package(
    PackageMarshaler* marshaler,
    const Package* package,
    uint8_t* bytes,
    size_t capacity,
    size_t* written
);
