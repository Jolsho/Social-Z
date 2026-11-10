/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "sz_common/requests/requests.h"
#include "sz_common/crypto.h"
#include "sz_common/hash.h"
#include <assert.h>

static void signed_request_round_trip(const KeyPair* owner) {
    _Static_assert(PACKAGE_FETCH_REQUEST_MAX_SIZE == 2152, "Maximum signed fetch request");
    HashT references[PACKAGE_FETCH_MAX_COUNT];
    for (size_t i = 0; i < PACKAGE_FETCH_MAX_COUNT; i++) {
        memset(references[i].b, (int)(i + 1), HASH_SIZE);
    }
    references[2] = references[0]; // Repeated references remain in request order.
    const uint32_t counts[] = {1, 3, PACKAGE_FETCH_MAX_COUNT};
    for (size_t n = 0; n < sizeof(counts) / sizeof(counts[0]); n++) {
        Request request = {.kind = REQUEST_FETCH_PACKAGES, .data.hash_batch = {
            .owner = owner->pub, .hashes = references, .count = counts[n], .expires = 99}};
        assert(sign_hash_batch_request(&request, &owner->priv) == 0);
        assert(valid_hash_batch_request(&request));
        uint8_t bytes[PACKAGE_FETCH_REQUEST_MAX_SIZE + 1];
        memset(bytes, 0xa5, sizeof(bytes));
        size_t size = marshal_hash_batch_request(bytes, &request);
        assert(size == HASH_BATCH_REQUEST_BASE_SIZE + counts[n] * HASH_SIZE && bytes[size] == 0xa5);
        const uint8_t prefix[] = {0, 1, 0, REQUEST_FETCH_PACKAGES};
        assert(memcmp(bytes, prefix, sizeof(prefix)) == 0);
        assert(memcmp(bytes + 4, owner->pub.b, KEY_SIZE) == 0);
        assert(bytes[36] == 0 && bytes[37] == 0 && bytes[38] == 0 && bytes[39] == counts[n]);
        assert(memcmp(bytes + HASH_BATCH_HEADER_SIZE, references, counts[n] * HASH_SIZE) == 0);

        Hasher hasher = new_hasher();
        hash_update(&hasher, bytes, size - SIGNATURE_SIZE);
        HashT expected = hash_finalize(&hasher), actual;
        assert(hash_batch_signing_hash(&actual, &request) == 0);
        assert(hash_is_equal(&actual, &expected));

        HashT storage[PACKAGE_FETCH_MAX_COUNT];
        Request parsed = {.data.hash_batch = {.hashes = storage, .capacity = PACKAGE_FETCH_MAX_COUNT}};
        assert(parse_request(&parsed, bytes, size) == 0);
        assert(parsed.kind == REQUEST_FETCH_PACKAGES && parsed.data.hash_batch.count == counts[n]);
        assert(parsed.data.hash_batch.expires == 0 && valid_hash_batch_request(&parsed));
        assert(memcmp(storage, references, counts[n] * HASH_SIZE) == 0);

        // No retained pointers into the host's encoded request, and no expiry added by this operation.
        memset(bytes, 0xdd, sizeof(bytes));
        assert(valid_hash_batch_request(&parsed));
        request.data.hash_batch.expires++;
        assert(valid_hash_batch_request(&request));
    }
}

static void rejected_requests_and_tampering(const KeyPair* owner, const KeyPair* other) {
    HashT references[PACKAGE_FETCH_MAX_COUNT + 1] = {{{1}}, {{2}}};
    Request request = {.kind = REQUEST_FETCH_PACKAGES, .data.hash_batch = {
        .owner = owner->pub, .hashes = references, .count = 2}};
    assert(sign_hash_batch_request(&request, &owner->priv) == 0);
    uint8_t bytes[HASH_BATCH_REQUEST_BASE_SIZE + sizeof(references) + 1];
    size_t size = marshal_hash_batch_request(bytes, &request);
    HashT storage[PACKAGE_FETCH_MAX_COUNT + 1];
    memset(storage, 0xa5, sizeof(storage));
    HashT original_storage[PACKAGE_FETCH_MAX_COUNT + 1];
    memcpy(original_storage, storage, sizeof(storage));
    Request output = {.data.hash_batch = {
        .hashes = storage, .capacity = PACKAGE_FETCH_MAX_COUNT + 1}};
    Request before = output;
    for (size_t length = 0; length < size; length++) {
        assert(parse_request(&output, bytes, length) == -1);
        assert(memcmp(&output, &before, sizeof(output)) == 0);
        assert(memcmp(storage, original_storage, sizeof(storage)) == 0);
    }
    assert(parse_request(&output, bytes, size + 1) == -1);
    output.data.hash_batch.capacity = 1;
    assert(parse_request(&output, bytes, size) == -1);
    assert(memcmp(storage, original_storage, sizeof(storage)) == 0);
    output = before;
    output.data.hash_batch.hashes = NULL;
    assert(parse_request(&output, bytes, size) == -1);

    // Every encoded owner/hash/count/kind/signature byte is authenticated or rejected structurally.
    for (size_t i = 0; i < size; i++) {
        bytes[i] ^= 1;
        Request changed = before;
        if (parse_request(&changed, bytes, size) == 0) {
            assert(!valid_hash_batch_request(&changed));
        }
        bytes[i] ^= 1;
    }
    Request changed = request;
    changed.kind = REQUEST_NEW_PERMISSIONS;
    assert(!valid_hash_batch_request(&changed));
    assert(sign_hash_batch_request(&changed, &owner->priv) == 0);
    changed.kind = REQUEST_FETCH_PACKAGES;
    assert(!valid_hash_batch_request(&changed)); // A signed permission batch cannot authorize fetches either.
    Signature signature = request.data.hash_batch.signature;
    assert(sign_hash_batch_request(&request, &other->priv) == -1);
    assert(memcmp(&request.data.hash_batch.signature, &signature, sizeof(signature)) == 0);

    const uint32_t invalid_counts[] = {0, PACKAGE_FETCH_MAX_COUNT + 1, UINT32_MAX};
    for (size_t i = 0; i < sizeof(invalid_counts) / sizeof(invalid_counts[0]); i++) {
        request.data.hash_batch.count = invalid_counts[i];
        HashT digest = {{0xa5}}, previous = digest;
        memset(bytes, 0xa5, sizeof(bytes));
        assert(marshal_hash_batch_request(bytes, &request) == 0);
        for (size_t j = 0; j < sizeof(bytes); j++) {
            assert(bytes[j] == 0xa5);
        }
        assert(hash_batch_signing_hash(&digest, &request) == -1);
        assert(hash_is_equal(&digest, &previous));
        assert(sign_hash_batch_request(&request, &owner->priv) == -1);
        assert(!valid_hash_batch_request(&request));
        assert(memcmp(&request.data.hash_batch.signature, &signature, sizeof(signature)) == 0);
    }

    // Correctly framed zero/65-item batches are legal for older operations, but not for fetches.
    const uint32_t framed_counts[] = {0, PACKAGE_FETCH_MAX_COUNT + 1};
    for (size_t i = 0; i < sizeof(framed_counts) / sizeof(framed_counts[0]); i++) {
        request.kind = REQUEST_NEW_PERMISSIONS;
        request.data.hash_batch.count = framed_counts[i];
        size = marshal_hash_batch_request(bytes, &request);
        assert(size == HASH_BATCH_REQUEST_BASE_SIZE + framed_counts[i] * HASH_SIZE);
        bytes[3] = REQUEST_FETCH_PACKAGES;
        output = before;
        memcpy(storage, original_storage, sizeof(storage));
        assert(parse_request(&output, bytes, size) == -1);
        assert(memcmp(&output, &before, sizeof(output)) == 0);
        assert(memcmp(storage, original_storage, sizeof(storage)) == 0);
    }
    request.kind = REQUEST_FETCH_PACKAGES;
    request.data.hash_batch.count = 1;
    request.data.hash_batch.hashes = NULL;
    assert(marshal_hash_batch_request(bytes, &request) == 0);
    assert(sign_hash_batch_request(&request, &owner->priv) == -1);
    assert(!valid_hash_batch_request(NULL));
}

static void response_round_trip(void) {
    _Static_assert(PACKAGE_FETCH_INITIAL_HEADER_SIZE == 10, "Reply header size");
    _Static_assert(PACKAGE_FETCH_INITIAL_MAX_SIZE == 138, "Maximum reply size");
    const uint32_t counts[] = {1, 3, PACKAGE_FETCH_MAX_COUNT};
    for (size_t n = 0; n < sizeof(counts) / sizeof(counts[0]); n++) {
        PackageFetchResponse response = {.status = PACKAGE_FETCH_BATCH_ACCEPTED, .count = counts[n]};
        for (uint32_t i = 0; i < response.count; i++) {
            response.items[i] = (PackageFetchItemStatus)(i % 3);
        }
        uint8_t bytes[PACKAGE_FETCH_INITIAL_MAX_SIZE + 1];
        memset(bytes, 0xa5, sizeof(bytes));
        size_t size = marshal_package_fetch_initial(bytes, &response);
        assert(size == PACKAGE_FETCH_INITIAL_HEADER_SIZE + 2 * counts[n]);
        const uint8_t header[] = {0, 1, 0, REQUEST_FETCH_PACKAGES, 0, 0, 0, 0, 0, (uint8_t)counts[n]};
        assert(memcmp(bytes, header, sizeof(header)) == 0 && bytes[size] == 0xa5);
        for (uint32_t i = 0; i < counts[n]; i++) {
            assert(bytes[10 + 2 * i] == 0 && bytes[11 + 2 * i] == i % 3);
        }

        PackageFetchResponse parsed;
        memset(&parsed, 0xa5, sizeof(parsed));
        PackageFetchResponse before = parsed;
        for (size_t length = 0; length < size; length++) {
            assert(parse_package_fetch_initial(&parsed, counts[n], bytes, length) == -1);
            assert(memcmp(&parsed, &before, sizeof(parsed)) == 0);
        }
        assert(parse_package_fetch_initial(&parsed, counts[n], bytes, size + 1) == -1);
        uint32_t other_count = counts[n] == 1 ? 2 : counts[n] - 1;
        assert(parse_package_fetch_initial(&parsed, other_count, bytes, size) == -1);
        const size_t fields[] = {0, 1, 2, 3, 4, 5, 6, 7, 8, 9};
        for (size_t i = 0; i < sizeof(fields) / sizeof(fields[0]); i++) {
            bytes[fields[i]] ^= 0x80;
            assert(parse_package_fetch_initial(&parsed, counts[n], bytes, size) == -1);
            assert(memcmp(&parsed, &before, sizeof(parsed)) == 0);
            bytes[fields[i]] ^= 0x80;
        }
        bytes[size - 1] = PACKAGE_FETCH_FAILED; // FAILED is only valid after admission, not in the initial snapshot.
        assert(parse_package_fetch_initial(&parsed, counts[n], bytes, size) == -1);
        assert(memcmp(&parsed, &before, sizeof(parsed)) == 0);
        bytes[size - 1] = (uint8_t)response.items[counts[n] - 1];
        assert(parse_package_fetch_initial(&parsed, counts[n], bytes, size) == 0);
        memset(bytes, 0xdd, sizeof(bytes));
        assert(parsed.status == PACKAGE_FETCH_BATCH_ACCEPTED && parsed.count == counts[n]);
        for (uint32_t i = 0; i < PACKAGE_FETCH_MAX_COUNT; i++) {
            assert(parsed.items[i] == (i < counts[n] ? response.items[i] : PACKAGE_FETCH_STORED));
        }
    }

    PackageFetchResponse denied = {.status = PACKAGE_FETCH_BATCH_DENIED};
    uint8_t bytes[PACKAGE_FETCH_INITIAL_HEADER_SIZE];
    assert(marshal_package_fetch_initial(bytes, &denied) == sizeof(bytes));
    const uint8_t expected[] = {0, 1, 0, REQUEST_FETCH_PACKAGES, 0, 1, 0, 0, 0, 0};
    assert(memcmp(bytes, expected, sizeof(expected)) == 0);
    PackageFetchResponse parsed;
    assert(parse_package_fetch_initial(&parsed, PACKAGE_FETCH_MAX_COUNT, bytes, sizeof(bytes)) == 0);
    assert(parsed.status == PACKAGE_FETCH_BATCH_DENIED && parsed.count == 0);
    assert(parse_package_fetch_initial(&parsed, 0, bytes, sizeof(bytes)) == -1);
    assert(parse_package_fetch_initial(&parsed, PACKAGE_FETCH_MAX_COUNT + 1, bytes, sizeof(bytes)) == -1);
    // FETCH_PACKAGES must never accept the older all-or-nothing six-byte hash-batch reply.
    assert(marshal_hash_batch_response(bytes, REQUEST_FETCH_PACKAGES, HASH_BATCH_APPLIED) == 0);
    HashBatchStatus status;
    assert(parse_hash_batch_response(&status, REQUEST_FETCH_PACKAGES, bytes, sizeof(bytes)) == -1);
}

static void invalid_response_writes(void) {
    uint8_t bytes[PACKAGE_FETCH_INITIAL_MAX_SIZE];
    memset(bytes, 0xa5, sizeof(bytes));
    for (int scenario = 0; scenario < 6; scenario++) {
        PackageFetchResponse response = {.status = PACKAGE_FETCH_BATCH_ACCEPTED};
        switch (scenario) {
            case 0: {
                break; // ACCEPTED must include a result for at least one request item.
            }
            case 1: {
                response.count = PACKAGE_FETCH_MAX_COUNT + 1;
                break;
            }
            case 2: {
                response.status = PACKAGE_FETCH_BATCH_DENIED;
                response.count = 1;
                break;
            }
            case 3: {
                response.status = (PackageFetchBatchStatus)99;
                break;
            }
            case 4: {
                response.count = 1;
                response.items[0] = (PackageFetchItemStatus)3;
                break;
            }
            case 5: {
                response.count = 1;
                response.items[0] = (PackageFetchItemStatus)-1;
                break;
            }
        }
        assert(marshal_package_fetch_initial(bytes, &response) == 0);
        for (size_t i = 0; i < sizeof(bytes); i++) {
            assert(bytes[i] == 0xa5);
        }
    }
    assert(marshal_package_fetch_initial(bytes, NULL) == 0);
    PackageFetchResponse response = {.status = PACKAGE_FETCH_BATCH_DENIED};
    assert(marshal_package_fetch_initial(NULL, &response) == 0);
    assert(parse_package_fetch_initial(&response, 1, NULL, sizeof(bytes)) == -1);
    assert(parse_package_fetch_initial(NULL, 1, bytes, sizeof(bytes)) == -1);
}

static void completion_frames(void) {
    _Static_assert(PACKAGE_FETCH_COMPLETION_SIZE == 4, "Indexed terminal update size");
    PackageFetchResponse progress = {.status = PACKAGE_FETCH_BATCH_ACCEPTED,
        .count = PACKAGE_FETCH_MAX_COUNT};
    for (uint32_t i = 0; i < progress.count; i++) {
        progress.items[i] = PACKAGE_FETCH_PENDING;
    }
    PackageFetchResponse before = progress;
    const PackageFetchItemStatus statuses[] = {PACKAGE_FETCH_STORED, PACKAGE_FETCH_FAILED};
    for (size_t i = 0; i < sizeof(statuses) / sizeof(statuses[0]); i++) {
        PackageFetchCompletion completion = {.index = 63, .status = statuses[i]};
        uint8_t bytes[PACKAGE_FETCH_COMPLETION_SIZE + 1];
        memset(bytes, 0xa5, sizeof(bytes));
        assert(marshal_package_fetch_completion(bytes, &completion) == PACKAGE_FETCH_COMPLETION_SIZE);
        const uint8_t expected[] = {0, 63, 0, (uint8_t)statuses[i]};
        assert(memcmp(bytes, expected, sizeof(expected)) == 0 && bytes[4] == 0xa5);
        PackageFetchCompletion parsed = {.index = 12, .status = PACKAGE_FETCH_DENIED};
        PackageFetchCompletion original = parsed;
        for (size_t size = 0; size < PACKAGE_FETCH_COMPLETION_SIZE; size++) {
            assert(parse_package_fetch_completion(&parsed, &progress, bytes, size) == -1);
            assert(memcmp(&parsed, &original, sizeof(parsed)) == 0);
        }
        assert(parse_package_fetch_completion(&parsed, &progress, bytes, sizeof(bytes)) == -1);
        assert(parse_package_fetch_completion(&parsed, &progress, bytes, PACKAGE_FETCH_COMPLETION_SIZE) == 0);
        memset(bytes, 0xdd, sizeof(bytes));
        assert(parsed.index == 63 && parsed.status == statuses[i]);
        assert(memcmp(&progress, &before, sizeof(progress)) == 0); // Caller, not codec, applies the update.
    }

    PackageFetchCompletion completion = {.index = 0, .status = PACKAGE_FETCH_STORED};
    uint8_t bytes[PACKAGE_FETCH_COMPLETION_SIZE];
    assert(marshal_package_fetch_completion(bytes, &completion) == sizeof(bytes));
    PackageFetchCompletion parsed = {.index = 12, .status = PACKAGE_FETCH_PENDING};
    PackageFetchCompletion original = parsed;
    for (int scenario = 0; scenario < 9; scenario++) {
        PackageFetchResponse state = progress;
        uint8_t changed[PACKAGE_FETCH_COMPLETION_SIZE];
        memcpy(changed, bytes, sizeof(changed));
        switch (scenario) {
            case 0: {
                changed[1] = PACKAGE_FETCH_MAX_COUNT;
                break;
            }
            case 1: {
                changed[0] = 1;
                break;
            }
            case 2: {
                state.count = 1;
                changed[1] = 1; // A valid global index may still be outside this smaller batch.
                break;
            }
            case 3: {
                changed[3] = PACKAGE_FETCH_PENDING;
                break;
            }
            case 4: {
                changed[3] = PACKAGE_FETCH_DENIED;
                break;
            }
            case 5: {
                changed[2] = 1;
                break;
            }
            case 6: {
                state.status = PACKAGE_FETCH_BATCH_DENIED;
                break;
            }
            case 7: {
                state.count = 0;
                break;
            }
            case 8: {
                state.count = PACKAGE_FETCH_MAX_COUNT + 1;
                break;
            }
        }
        assert(parse_package_fetch_completion(&parsed, &state, changed, sizeof(changed)) == -1);
        assert(memcmp(&parsed, &original, sizeof(parsed)) == 0);
    }
    const PackageFetchItemStatus terminal[] = {
        PACKAGE_FETCH_STORED, PACKAGE_FETCH_DENIED, PACKAGE_FETCH_FAILED,
    };
    for (size_t i = 0; i < sizeof(terminal) / sizeof(terminal[0]); i++) {
        progress.items[0] = terminal[i];
        assert(parse_package_fetch_completion(&parsed, &progress, bytes, sizeof(bytes)) == -1);
        assert(memcmp(&parsed, &original, sizeof(parsed)) == 0);
    }
    assert(parse_package_fetch_completion(NULL, &progress, bytes, sizeof(bytes)) == -1);
    assert(parse_package_fetch_completion(&parsed, NULL, bytes, sizeof(bytes)) == -1);
    assert(parse_package_fetch_completion(&parsed, &progress, NULL, sizeof(bytes)) == -1);

    const PackageFetchCompletion invalid[] = {
        {.index = PACKAGE_FETCH_MAX_COUNT, .status = PACKAGE_FETCH_STORED},
        {.index = UINT16_MAX, .status = PACKAGE_FETCH_FAILED},
        {.index = 0, .status = PACKAGE_FETCH_PENDING},
        {.index = 0, .status = PACKAGE_FETCH_DENIED},
        {.index = 0, .status = (PackageFetchItemStatus)-1},
    };
    memset(bytes, 0xa5, sizeof(bytes));
    for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); i++) {
        assert(marshal_package_fetch_completion(bytes, &invalid[i]) == 0);
        for (size_t j = 0; j < sizeof(bytes); j++) {
            assert(bytes[j] == 0xa5);
        }
    }
    assert(marshal_package_fetch_completion(NULL, &completion) == 0);
    assert(marshal_package_fetch_completion(bytes, NULL) == 0);
}

static void completions_in_original_response(void) {
    _Static_assert(PACKAGE_FETCH_RESPONSE_MAX_SIZE == 394, "Largest initial snapshot plus all completions");
    PackageFetchResponse initial = {.status = PACKAGE_FETCH_BATCH_ACCEPTED,
        .count = PACKAGE_FETCH_MAX_COUNT};
    for (uint32_t i = 0; i < initial.count; i++) {
        initial.items[i] = PACKAGE_FETCH_PENDING;
    }
    uint8_t bytes[PACKAGE_FETCH_RESPONSE_MAX_SIZE + 1];
    memset(bytes, 0xa5, sizeof(bytes));
    size_t initial_size = marshal_package_fetch_initial(bytes, &initial);
    assert(initial_size == PACKAGE_FETCH_INITIAL_MAX_SIZE);
    size_t cursor = initial_size;
    for (uint16_t i = 0; i < initial.count; i++) {
        PackageFetchCompletion completion = {.index = (uint16_t)(initial.count - 1 - i),
            .status = i % 2 ? PACKAGE_FETCH_FAILED : PACKAGE_FETCH_STORED};
        cursor += marshal_package_fetch_completion(bytes + cursor, &completion);
    }
    assert(cursor == PACKAGE_FETCH_RESPONSE_MAX_SIZE && bytes[cursor] == 0xa5);

    // A host may split anywhere or coalesce the whole response. Only hand complete frames to each codec.
    for (size_t available = 0; available <= cursor; available++) {
        PackageFetchResponse progress;
        if (available < initial_size) {
            assert(parse_package_fetch_initial(&progress, initial.count, bytes, available) == -1);
            continue;
        }
        assert(parse_package_fetch_initial(&progress, initial.count, bytes, initial_size) == 0);
        size_t completed = 0;
        for (size_t offset = initial_size; offset + PACKAGE_FETCH_COMPLETION_SIZE <= available;
             offset += PACKAGE_FETCH_COMPLETION_SIZE) {
            PackageFetchCompletion completion;
            assert(parse_package_fetch_completion(&completion, &progress, bytes + offset,
                                                  PACKAGE_FETCH_COMPLETION_SIZE) == 0);
            progress.items[completion.index] = completion.status;
            assert(parse_package_fetch_completion(&completion, &progress, bytes + offset,
                                                  PACKAGE_FETCH_COMPLETION_SIZE) == -1);
            completed++;
        }
        size_t pending = 0;
        for (uint32_t i = 0; i < progress.count; i++) {
            pending += progress.items[i] == PACKAGE_FETCH_PENDING;
        }
        assert(pending == initial.count - completed);
        assert((pending == 0) == (available == cursor)); // Premature EOF is never batch success.
    }

    // Mixed initial results: only PENDING entries generate a completion, identified by their original index.
    initial.count = 4;
    initial.items[0] = PACKAGE_FETCH_STORED;
    initial.items[1] = PACKAGE_FETCH_DENIED;
    initial.items[2] = PACKAGE_FETCH_PENDING;
    initial.items[3] = PACKAGE_FETCH_PENDING;
    initial_size = marshal_package_fetch_initial(bytes, &initial);
    PackageFetchResponse progress;
    assert(parse_package_fetch_initial(&progress, 4, bytes, initial_size) == 0);
    for (uint16_t index = 3; index > 1; index--) {
        PackageFetchCompletion completion = {.index = index, .status = PACKAGE_FETCH_STORED};
        assert(marshal_package_fetch_completion(bytes, &completion) == PACKAGE_FETCH_COMPLETION_SIZE);
        assert(parse_package_fetch_completion(&completion, &progress, bytes,
                                              PACKAGE_FETCH_COMPLETION_SIZE) == 0);
        progress.items[completion.index] = completion.status;
    }
    assert(progress.items[0] == PACKAGE_FETCH_STORED && progress.items[1] == PACKAGE_FETCH_DENIED);
    assert(progress.items[2] == PACKAGE_FETCH_STORED && progress.items[3] == PACKAGE_FETCH_STORED);

    // With no initial pending entries, the initial snapshot itself is the entire response.
    initial.count = 2;
    initial_size = marshal_package_fetch_initial(bytes, &initial);
    assert(parse_package_fetch_initial(&progress, 2, bytes, initial_size) == 0);
    PackageFetchCompletion invalid = {.index = 0, .status = PACKAGE_FETCH_FAILED};
    assert(marshal_package_fetch_completion(bytes, &invalid) == PACKAGE_FETCH_COMPLETION_SIZE);
    assert(parse_package_fetch_completion(&invalid, &progress, bytes, PACKAGE_FETCH_COMPLETION_SIZE) == -1);
}

int main(void) {
    KeyPair owner, other;
    assert(new_keypair(&owner) == 0 && new_keypair(&other) == 0);
    signed_request_round_trip(&owner);
    rejected_requests_and_tampering(&owner, &other);
    response_round_trip();
    invalid_response_writes();
    completion_frames();
    completions_in_original_response();
    return 0;
}
