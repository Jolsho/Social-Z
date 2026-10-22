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
    0, 0, 0, 0, 0, 0, 0, 3,
    0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 4,
    'a', 'b', 'c', 0, 0xff, 1, 2
};

static void metadata_batches(void) {
    for (uint32_t batch = 1; batch <= 3; batch++) {
        PackageFile package = {0};
        assert(parse_package_file_header(&package, encoded, sizeof(encoded)) == PACKAGE_MORE);
        assert(package.blob_count == 3);

        for (uint32_t first = 0; first < 3; first += batch) {
            uint32_t count = batch;
            if (count > 3 - first) {
                count = 3 - first;
            }
            assert(parse_package_file_sizes(
                &package, first, encoded + 6 + first * 8, count, sizeof(encoded)
            ) == (first + count == 3 ? PACKAGE_DONE : PACKAGE_MORE));
        }

        assert(package.blobs[0].offset == 30 && package.blobs[0].size == 3);
        assert(package.blobs[1].offset == 33 && package.blobs[1].size == 0);
        assert(package.blobs[2].offset == 33 && package.blobs[2].size == 4);
        free(package.blobs);
    }
}

static void malformed(void) {
    const size_t fields[] = {1, 5, 6, 13};
    for (size_t i = 0; i < sizeof(fields) / sizeof(fields[0]); i++) {
        uint8_t invalid[sizeof(encoded)];
        memcpy(invalid, encoded, sizeof(encoded));
        invalid[fields[i]] = 0xff;
        PackageFile package = {0};
        int result = parse_package_file_header(&package, invalid, sizeof(invalid));
        if (result != PACKAGE_ERR) {
            result = parse_package_file_sizes(&package, 0, invalid + 6, 3, sizeof(invalid));
        }
        assert(result == PACKAGE_ERR);
        free(package.blobs);
    }

    // Payload lengths must account for the exact file size: no truncation or trailing bytes.
    for (uint64_t size = 30; size <= sizeof(encoded) + 1; size++) {
        PackageFile package = {0};
        assert(parse_package_file_header(&package, encoded, size) == PACKAGE_MORE);
        assert(parse_package_file_sizes(&package, 0, encoded + 6, 3, size) ==
               (size == sizeof(encoded) ? PACKAGE_DONE : PACKAGE_ERR));
        free(package.blobs);
    }
    PackageFile package = {0};
    assert(parse_package_file_header(&package, encoded, 5) == PACKAGE_ERR);
    assert(parse_package_file_header(&package, encoded, 29) == PACKAGE_ERR);
    const uint8_t zero_count[] = {0, 1, 0, 0, 0, 0};
    assert(parse_package_file_header(&package, zero_count, 6) == PACKAGE_ERR);
    assert(package.blobs == NULL);
}

static void empty_blob(void) {
    const uint8_t empty[] = {0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0};
    PackageFile metadata = {0};
    assert(parse_package_file_header(&metadata, empty, sizeof(empty)) == PACKAGE_MORE);
    assert(parse_package_file_sizes(&metadata, 0, empty + 6, 1, sizeof(empty)) == PACKAGE_DONE);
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

int main(void) {
    metadata_batches();
    malformed();
    empty_blob();
    marshal_chunks();
    invalid_marshal_input();
    return 0;
}
