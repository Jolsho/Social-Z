/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "package/package_codec.h"
#include <stdlib.h>
#include <string.h>

enum {
    PACKAGE_BLOB_SIZE_BYTES = 8  // one big-endian u64 length
};

static uint64_t read_uint(const uint8_t* bytes, size_t size) {
    uint64_t value = 0;

    for (size_t i = 0; i < size; i++) {
        value = (value << 8) | bytes[i];
    }

    return value;
}

int parse_package_file_header(
    PackageFile* package, const uint8_t* bytes, uint64_t file_size
) {
    uint16_t version = (uint16_t)read_uint(bytes, 2);
    uint32_t count = (uint32_t)read_uint(bytes + 2, 4);
    if (version != 1 || !count || file_size < PACKAGE_HEADER_SIZE ||
        count > (file_size - PACKAGE_HEADER_SIZE) / PACKAGE_BLOB_SIZE_BYTES ||
        (uint64_t)count * sizeof(PackageFileBlob) > SIZE_MAX) {
        return PACKAGE_ERR;
    }

    package->blobs = calloc(count, sizeof(*package->blobs));
    if (!package->blobs) {
        return PACKAGE_ERR;
    }
    package->blob_count = count;
    uint64_t timestamp = read_uint(bytes + 6, 8);
    memcpy(&package->created_at, &timestamp, sizeof(timestamp));
    return PACKAGE_MORE;
}

int parse_package_file_sizes(
    PackageFile* package, uint32_t first, const uint8_t* bytes,
    uint32_t count, uint64_t file_size
) {
    uint64_t offset = first
        ? package->blobs[first - 1].offset + package->blobs[first - 1].size
        : PACKAGE_HEADER_SIZE + (uint64_t)package->blob_count * PACKAGE_BLOB_SIZE_BYTES;

    for (uint32_t i = first; i < first + count; i++) {
        uint64_t size = read_uint(bytes, PACKAGE_BLOB_SIZE_BYTES);
        if (size > file_size - offset) {
            return PACKAGE_ERR;
        }
        package->blobs[i] = (PackageFileBlob){.offset = offset, .size = size};
        offset += size;
        bytes += PACKAGE_BLOB_SIZE_BYTES;
    }

    if (first + count == package->blob_count) {
        return offset == file_size ? PACKAGE_DONE : PACKAGE_ERR;
    }
    return PACKAGE_MORE;
}

static void write_uint(uint8_t* bytes, uint64_t value, size_t size) {
    while (size) {
        bytes[--size] = (uint8_t)value;
        value >>= 8;
    }
}

int marshal_package(
    PackageMarshaler* marshaler,
    const Package* package,
    uint8_t* bytes,
    size_t capacity,
    size_t* written
) {
    if (!marshaler || !package || !written || (capacity && !bytes) ||
        !package->blob_count || !package->blobs) {
        return PACKAGE_ERR;
    }

    size_t count = package->blob_count;
    if (count > (SIZE_MAX - PACKAGE_HEADER_SIZE) / PACKAGE_BLOB_SIZE_BYTES) {
        return PACKAGE_ERR;
    }
    size_t framing_size = PACKAGE_HEADER_SIZE + count * PACKAGE_BLOB_SIZE_BYTES;
    if (package->size > SIZE_MAX - framing_size) {
        return PACKAGE_ERR;
    }

    // Validate before emitting anything; later calls rely on the package remaining unchanged.
    if (!marshaler->offset) {
        size_t total = 0;
        for (uint32_t i = 0; i < package->blob_count; i++) {
            const PackageBlob* blob = &package->blobs[i];
            if (blob->size > package->size - total || (blob->size && !blob->bytes)) {
                return PACKAGE_ERR;
            }
            total += blob->size;
        }
        if (total != package->size) {
            return PACKAGE_ERR;
        }
    }

    // offset is the wire position across calls; used counts bytes in this output chunk.
    size_t used = 0;
    if (marshaler->offset < PACKAGE_HEADER_SIZE) {
        uint8_t header[PACKAGE_HEADER_SIZE];
        write_uint(header, 1, 2);
        write_uint(header + 2, package->blob_count, 4);
        // Preserve signed timestamps as 64 wire bits, including dates before the Unix epoch.
        uint64_t timestamp;
        memcpy(&timestamp, &package->created_at, sizeof(timestamp));
        write_uint(header + 6, timestamp, 8);

        size_t take = PACKAGE_HEADER_SIZE - marshaler->offset;
        if (take > capacity) {
            take = capacity;
        }
        if (take) {
            memcpy(bytes, header + marshaler->offset, take);
        }
        marshaler->offset += take;
        used += take;
    }

    while (marshaler->offset >= PACKAGE_HEADER_SIZE &&
           marshaler->offset < framing_size && used < capacity) {
        // Divide to find the size-table entry; remainder resumes a partly written u64.
        size_t position = marshaler->offset - PACKAGE_HEADER_SIZE;
        size_t field_offset = position % PACKAGE_BLOB_SIZE_BYTES;
        uint8_t length[PACKAGE_BLOB_SIZE_BYTES];
        write_uint(
            length, package->blobs[position / PACKAGE_BLOB_SIZE_BYTES].size, sizeof(length)
        );

        size_t take = PACKAGE_BLOB_SIZE_BYTES - field_offset;
        if (take > capacity - used) {
            take = capacity - used;
        }
        memcpy(bytes + used, length + field_offset, take);
        marshaler->offset += take;
        used += take;
    }

    while (marshaler->offset >= framing_size && marshaler->blob_index < package->blob_count) {
        const PackageBlob* blob = &package->blobs[marshaler->blob_index];
        size_t take = blob->size - marshaler->blob_offset;
        if (take > capacity - used) {
            take = capacity - used;
        }
        if (take) {
            memcpy(bytes + used, blob->bytes + marshaler->blob_offset, take);
        }
        marshaler->offset += take;
        marshaler->blob_offset += take;
        used += take;

        // Empty blobs advance too, even when this output chunk has no room left.
        if (marshaler->blob_offset < blob->size) {
            break;
        }
        marshaler->blob_offset = 0;
        marshaler->blob_index++;
    }

    *written = used;
    return marshaler->blob_index == package->blob_count ? PACKAGE_DONE : PACKAGE_MORE;
}
