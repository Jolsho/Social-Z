/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "package/package_codec.h"
#include <assert.h>
#include <string.h>
#include <stdlib.h>

// A size table precedes three payloads: "abc", an empty blob, and four binary bytes.
static const uint8_t encoded[] = {
    0, 1, 0, 0, 0, 3,
    1, 2, 3, 4, 5, 6, 7, 8, // Signed creation time, encoded as big-endian bits.
    0, 0, 0, 0, 0, 0, 0, 3,
    0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 4,
    'a', 'b', 'c', 0, 0xff, 1, 2
};

static void metadata_batches(void) {
    for (uint32_t batch = 1; batch <= 3; batch++) {
        PackageFile package = {0};
        assert(parse_package_file_header(&package, encoded, sizeof(encoded)) == PACKAGE_MORE);
        assert(package.blob_count == 3 && package.created_at == INT64_C(0x0102030405060708));

        for (uint32_t first = 0; first < 3; first += batch) {
            uint32_t count = batch;
            if (count > 3 - first) {
                count = 3 - first;
            }
            assert(parse_package_file_sizes(
                &package, first, encoded + PACKAGE_HEADER_SIZE + first * 8, count, sizeof(encoded)
            ) == (first + count == 3 ? PACKAGE_DONE : PACKAGE_MORE));
        }

        assert(package.blobs[0].offset == 38 && package.blobs[0].size == 3);
        assert(package.blobs[1].offset == 41 && package.blobs[1].size == 0);
        assert(package.blobs[2].offset == 41 && package.blobs[2].size == 4);
        free(package.blobs);
    }
}

static void malformed(void) {
    const size_t fields[] = {1, 5, PACKAGE_HEADER_SIZE, PACKAGE_HEADER_SIZE + 7};
    for (size_t i = 0; i < sizeof(fields) / sizeof(fields[0]); i++) {
        uint8_t invalid[sizeof(encoded)];
        memcpy(invalid, encoded, sizeof(encoded));
        invalid[fields[i]] = 0xff;
        PackageFile package = {0};
        int result = parse_package_file_header(&package, invalid, sizeof(invalid));
        if (result != PACKAGE_ERR) {
            result = parse_package_file_sizes(&package, 0, invalid + PACKAGE_HEADER_SIZE, 3, sizeof(invalid));
        }
        assert(result == PACKAGE_ERR);
        free(package.blobs);
    }

    // Payload lengths must account for the exact file size: no truncation or trailing bytes.
    for (uint64_t size = 38; size <= sizeof(encoded) + 1; size++) {
        PackageFile package = {0};
        assert(parse_package_file_header(&package, encoded, size) == PACKAGE_MORE);
        assert(parse_package_file_sizes(&package, 0, encoded + PACKAGE_HEADER_SIZE, 3, size) ==
               (size == sizeof(encoded) ? PACKAGE_DONE : PACKAGE_ERR));
        free(package.blobs);
    }
    PackageFile package = {0};
    assert(parse_package_file_header(&package, encoded, 5) == PACKAGE_ERR);
    assert(parse_package_file_header(&package, encoded, 37) == PACKAGE_ERR);
    const uint8_t zero_count[PACKAGE_HEADER_SIZE] = {0, 1};
    assert(parse_package_file_header(&package, zero_count, sizeof(zero_count)) == PACKAGE_ERR);
    assert(package.blobs == NULL);
}

static void empty_blob(void) {
    const uint8_t empty[PACKAGE_HEADER_SIZE + 8] = {0, 1, 0, 0, 0, 1};
    PackageFile metadata = {0};
    assert(parse_package_file_header(&metadata, empty, sizeof(empty)) == PACKAGE_MORE);
    assert(parse_package_file_sizes(&metadata, 0, empty + PACKAGE_HEADER_SIZE, 1, sizeof(empty)) == PACKAGE_DONE);
    assert(metadata.blobs[0].offset == sizeof(empty) && metadata.blobs[0].size == 0);
    free(metadata.blobs);

    PackageBlob blob = {0};
    Package package = {.blobs = &blob, .blob_count = 1};
    PackageMarshaler marshaler = {0};
    uint8_t output[sizeof(empty)];
    size_t written;
    assert(marshal_package(&marshaler, &package, output, sizeof(output), &written) == PACKAGE_DONE);
    assert(written == sizeof(empty) && memcmp(output, empty, sizeof(empty)) == 0);
}

static void marshal_chunks(void) {
    uint8_t data[] = {'a', 'b', 'c', 0, 0xff, 1, 2};
    PackageBlob blobs[] = {{3, data}, {0, data + 3}, {4, data + 3}};
    Package source = {
        .created_at = INT64_C(0x0102030405060708),
        .blobs = blobs, .blob_count = 3, .bytes = data, .size = sizeof(data)
    };

    for (size_t capacity = 1; capacity <= sizeof(encoded) + 3; capacity++) {
        PackageMarshaler marshaler = {0};
        uint8_t chunk[sizeof(encoded) + 3];
        size_t offset = 0;
        int status;

        do {
            memset(chunk, 0xaa, sizeof(chunk));
            size_t written;
            status = marshal_package(&marshaler, &source, chunk, capacity, &written);
            assert(status == PACKAGE_MORE || status == PACKAGE_DONE);
            assert(written <= capacity && written <= sizeof(encoded) - offset);
            assert(memcmp(chunk, encoded + offset, written) == 0);
            for (size_t i = written; i < sizeof(chunk); i++) {
                assert(chunk[i] == 0xaa);
            }
            offset += written;
        } while (status != PACKAGE_DONE);

        assert(offset == sizeof(encoded));
        size_t written = 99;
        assert(marshal_package(&marshaler, &source, NULL, 0, &written) == PACKAGE_DONE);
        assert(written == 0);
    }
}

static void invalid_marshal_input(void) {
    uint8_t data[] = {'a', 'b', 'c', 0, 0xff, 1, 2};
    PackageBlob blobs[] = {{3, data}, {0, data + 3}, {4, data + 3}};
    Package source = {
        .created_at = INT64_C(0x0102030405060708),
        .blobs = blobs, .blob_count = 3, .bytes = data, .size = sizeof(data)
    };
    PackageMarshaler marshaler = {0};
    uint8_t output[sizeof(encoded)];
    memset(output, 0xaa, sizeof(output));
    size_t written = 99;

    source.blobs[0].size = SIZE_MAX;
    assert(marshal_package(&marshaler, &source, output, sizeof(output), &written) == PACKAGE_ERR);
    assert(written == 99 && marshaler.offset == 0);
    for (size_t i = 0; i < sizeof(output); i++) {
        assert(output[i] == 0xaa);
    }
    source.blobs[0].size = 3;

    uint8_t* bytes = source.blobs[0].bytes;
    source.blobs[0].bytes = NULL;
    assert(marshal_package(&marshaler, &source, output, sizeof(output), &written) == PACKAGE_ERR);
    source.blobs[0].bytes = bytes;
    source.size = SIZE_MAX;
    assert(marshal_package(&marshaler, &source, output, sizeof(output), &written) == PACKAGE_ERR);
    source.size = 7;
    assert(marshal_package(&marshaler, &source, NULL, 1, &written) == PACKAGE_ERR);
    assert(marshal_package(&marshaler, &source, NULL, 0, &written) == PACKAGE_MORE);
    assert(written == 0 && marshaler.offset == 0);
}

static void creation_times(void) {
    const int64_t times[] = {0, -1, INT64_MIN, INT64_MAX};
    const uint8_t expected[][8] = {
        {0},
        {0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff},
        {0x80, 0, 0, 0, 0, 0, 0, 0},
        {0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff},
    };
    PackageBlob blob = {0};
    for (size_t i = 0; i < sizeof(times) / sizeof(times[0]); i++) {
        Package source = {.created_at = times[i], .blob_count = 1, .blobs = &blob};
        PackageMarshaler marshaler = {0};
        uint8_t bytes[PACKAGE_HEADER_SIZE + 8];
        size_t written;
        assert(marshal_package(&marshaler, &source, bytes, sizeof(bytes), &written) == PACKAGE_DONE);
        assert(written == sizeof(bytes) && memcmp(bytes + 6, expected[i], 8) == 0);
        PackageFile parsed = {0};
        assert(parse_package_file_header(&parsed, bytes, sizeof(bytes)) == PACKAGE_MORE);
        assert(parsed.created_at == times[i]);
        assert(parse_package_file_sizes(&parsed, 0, bytes + PACKAGE_HEADER_SIZE, 1,
            sizeof(bytes)) == PACKAGE_DONE);
        free(parsed.blobs);
    }
}

int main(void) {
    metadata_batches();
    malformed();
    empty_blob();
    marshal_chunks();
    invalid_marshal_input();
    creation_times();
    return 0;
}
