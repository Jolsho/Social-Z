/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "sz_common/requests/requests.h"
#include "sz_common/crypto.h"
#include "sz_common/hash.h"
#include <assert.h>

static void signed_request_round_trip(RequestKind kind, const KeyPair* owner) {
    Request request = {.kind = kind, .data.inbox = {
        .owner = owner->pub, .before_block_id = UINT64_C(0x0102030405060708), .message_hash = {{0x55}}, .read = INBOX_READ,
    }};
    assert(sign_inbox_request(&request, &owner->priv) == 0);
    assert(verify_inbox_request_signature(&request));

    uint8_t bytes[INBOX_SET_READ_REQUEST_SIZE + 1];
    memset(bytes, 0xa5, sizeof(bytes));
    size_t size = marshal_inbox_request(bytes, &request);
    size_t expected_size = kind != REQUEST_INBOX_SET_READ ? 108 : 133;
    assert(size == expected_size && bytes[size] == 0xa5);
    const uint8_t prefix[] = {0, 1, 0, (uint8_t)kind};
    assert(memcmp(bytes, prefix, sizeof(prefix)) == 0);
    assert(memcmp(bytes + 4, owner->pub.b, KEY_SIZE) == 0);
    if (kind == REQUEST_INBOX_SET_READ) {
        assert(memcmp(bytes + 36, request.data.inbox.message_hash.b, HASH_SIZE) == 0);
        assert(bytes[68] == 1);
    } else {
        for (size_t i = 0; i < 8; i++) {
            assert(bytes[36 + i] == i + 1);
        }
    }
    assert(memcmp(bytes + size - SIGNATURE_SIZE,
                  request.data.inbox.signature.b, SIGNATURE_SIZE) == 0);

    static const uint8_t domain[] = "sz/inbox-request";
    Hasher hasher = new_hasher();
    hash_update(&hasher, domain, sizeof(domain) - 1);
    hash_update(&hasher, bytes, size - SIGNATURE_SIZE);
    HashT expected = hash_finalize(&hasher), actual;
    assert(inbox_request_signing_hash(&actual, &request) == 0);
    assert(hash_is_equal(&actual, &expected));

    Request parsed;
    memset(&parsed, 0xa5, sizeof(parsed));
    assert(parse_request(&parsed, bytes, size) == 0);
    assert(parsed.kind == kind && verify_inbox_request_signature(&parsed));
    if (kind != REQUEST_INBOX_SET_READ) {
        assert(parsed.data.inbox.before_block_id == request.data.inbox.before_block_id);
        HashT zero = {0};
        assert(hash_is_equal(&parsed.data.inbox.message_hash, &zero));
        assert(parsed.data.inbox.read == INBOX_UNREAD);
        request.data.inbox.message_hash.b[0] ^= 1;
        request.data.inbox.read = (InboxReadState)99;
        assert(inbox_request_signing_hash(&actual, &request) == 0);
        assert(hash_is_equal(&actual, &expected)); // GET ignores fields absent from its wire format.
    } else {
        assert(parsed.data.inbox.before_block_id == 0);
        assert(parsed.data.inbox.read == INBOX_READ);
        assert(hash_is_equal(&parsed.data.inbox.message_hash, &request.data.inbox.message_hash));
    }

    // Every transmitted field is authenticated, including owner, operation, flag, and signature.
    for (size_t i = 0; i < size; i++) {
        bytes[i] ^= 1;
        Request tampered = {0};
        if (parse_request(&tampered, bytes, size) == 0) {
            assert(!verify_inbox_request_signature(&tampered));
        }
        bytes[i] ^= 1;
    }
    Request changed = parsed;
    changed.kind = kind != REQUEST_INBOX_SET_READ ? REQUEST_INBOX_SET_READ : REQUEST_INBOX_GET;
    assert(!verify_inbox_request_signature(&changed));
    if (kind != REQUEST_INBOX_SET_READ) {
        changed = parsed;
        changed.kind = kind == REQUEST_INBOX_GET ? REQUEST_VOUCHER_INBOX_GET : REQUEST_INBOX_GET;
        assert(!verify_inbox_request_signature(&changed)); // Queue selectors are signature-bound.
    }

    uint8_t before[sizeof(parsed)];
    memcpy(before, &parsed, sizeof(parsed));
    for (size_t available = 0; available < size; available++) {
        assert(parse_request(&parsed, bytes, available) == -1);
        assert(memcmp(&parsed, before, sizeof(parsed)) == 0);
    }
    assert(parse_request(&parsed, bytes, size + 1) == -1);
    if (kind == REQUEST_INBOX_SET_READ) {
        bytes[68] = 2;
        assert(parse_request(&parsed, bytes, size) == -1);
        assert(memcmp(&parsed, before, sizeof(parsed)) == 0);
        bytes[68] = 1;
    }

    uint8_t saved[INBOX_SET_READ_REQUEST_SIZE];
    memcpy(saved, bytes, size);
    memset(bytes, 0xdd, sizeof(bytes)); // No owner/hash/signature bytes remain borrowed from host storage.
    assert(verify_inbox_request_signature(&parsed));
    assert(marshal_inbox_request(bytes, &parsed) == size);
    assert(memcmp(bytes, saved, size) == 0);
}

static void rejected_request_signing(const KeyPair* owner, const KeyPair* other) {
    Request request = {.kind = REQUEST_INBOX_SET_READ, .data.inbox = {
        .owner = owner->pub, .message_hash = {{0x55}}, .read = INBOX_UNREAD,
    }};
    assert(sign_inbox_request(&request, &owner->priv) == 0);
    assert(verify_inbox_request_signature(&request));
    Signature before = request.data.inbox.signature;
    assert(sign_inbox_request(&request, &other->priv) == -1);
    assert(memcmp(&before, &request.data.inbox.signature, sizeof(before)) == 0);
    assert(sign_inbox_request(&request, NULL) == -1);

    uint8_t bytes[INBOX_SET_READ_REQUEST_SIZE], original[INBOX_SET_READ_REQUEST_SIZE];
    memset(bytes, 0xa5, sizeof(bytes));
    memcpy(original, bytes, sizeof(bytes));
    for (int scenario = 0; scenario < 3; scenario++) {
        request.kind = scenario == 2 ? REQUEST_BLOB_DELETE : REQUEST_INBOX_SET_READ;
        request.data.inbox.read = scenario == 0 ? (InboxReadState)2 : (InboxReadState)-1;
        assert(marshal_inbox_request(bytes, &request) == 0);
        assert(memcmp(bytes, original, sizeof(bytes)) == 0);
        HashT hash = {{0x66}}, saved = hash;
        assert(inbox_request_signing_hash(&hash, &request) == -1);
        assert(hash_is_equal(&hash, &saved));
        assert(sign_inbox_request(&request, &owner->priv) == -1);
        assert(memcmp(&before, &request.data.inbox.signature, sizeof(before)) == 0);
        assert(!verify_inbox_request_signature(&request));
    }
    assert(sign_inbox_request(NULL, &owner->priv) == -1);
    assert(inbox_request_signing_hash(NULL, &request) == -1);
    assert(!verify_inbox_request_signature(NULL));
}

static void response_headers(void) {
    const RequestKind kinds[] = {REQUEST_INBOX_GET, REQUEST_VOUCHER_INBOX_GET, REQUEST_INBOX_SET_READ};
    for (size_t i = 0; i < sizeof(kinds) / sizeof(kinds[0]); i++) {
        for (int denied = 0; denied <= 1; denied++) {
            RequestKind kind = kinds[i];
            InboxResponse response = {.status = denied ? INBOX_RESPONSE_DENIED : INBOX_RESPONSE_OK};
            if (kind != REQUEST_INBOX_SET_READ && !denied) {
                response.page_size = UINT64_C(0x0102030405060708);
                response.has_older = true;
            }
            uint8_t bytes[INBOX_GET_RESPONSE_SIZE + 1];
            memset(bytes, 0xa5, sizeof(bytes));
            size_t size = marshal_inbox_response(bytes, kind, &response);
            assert(size == (kind != REQUEST_INBOX_SET_READ ? 15 : 6));
            const uint8_t prefix[] = {0, 1, 0, (uint8_t)kind, 0, (uint8_t)denied};
            assert(memcmp(bytes, prefix, sizeof(prefix)) == 0 && bytes[size] == 0xa5);
            if (kind != REQUEST_INBOX_SET_READ) {
                assert(bytes[14] == (denied ? 0 : 1));
                for (size_t j = 0; j < 8; j++) {
                    assert(bytes[6 + j] == (denied ? 0 : j + 1));
                }
            }

            InboxResponse parsed;
            memset(&parsed, 0xa5, sizeof(parsed));
            assert(parse_inbox_response(&parsed, kind, bytes, size) == 0);
            assert(parsed.status == response.status && parsed.page_size == response.page_size);
            assert(parsed.has_older == response.has_older);
            uint8_t before[sizeof(parsed)];
            memcpy(before, &parsed, sizeof(parsed));
            for (size_t available = 0; available < size; available++) {
                assert(parse_inbox_response(&parsed, kind, bytes, available) == -1);
                assert(memcmp(&parsed, before, sizeof(parsed)) == 0);
            }
            assert(parse_inbox_response(&parsed, kind, bytes, size + 1) == -1);
            assert(parse_inbox_response(&parsed, REQUEST_BLOB_GET, bytes, size) == -1);
            RequestKind other = kind != REQUEST_INBOX_SET_READ ? REQUEST_INBOX_SET_READ : REQUEST_INBOX_GET;
            assert(parse_inbox_response(&parsed, other, bytes, size) == -1);
            for (size_t field = 0; field < sizeof(prefix); field++) {
                bytes[field] ^= 0x80;
                assert(parse_inbox_response(&parsed, kind, bytes, size) == -1);
                assert(memcmp(&parsed, before, sizeof(parsed)) == 0);
                bytes[field] ^= 0x80;
            }
            if (kind != REQUEST_INBOX_SET_READ && denied) {
                bytes[13] = 1;
                assert(parse_inbox_response(&parsed, kind, bytes, size) == -1);
                assert(memcmp(&parsed, before, sizeof(parsed)) == 0);
            }
            if (kind != REQUEST_INBOX_SET_READ) {
                bytes[14] = 2;
                assert(parse_inbox_response(&parsed, kind, bytes, size) == -1);
                assert(memcmp(&parsed, before, sizeof(parsed)) == 0);
            }
        }
    }

    InboxResponse response = {.status = INBOX_RESPONSE_OK};
    uint8_t bytes[INBOX_GET_RESPONSE_SIZE];
    assert(marshal_inbox_response(bytes, REQUEST_INBOX_GET, &response) == sizeof(bytes));
    InboxResponse parsed;
    assert(parse_inbox_response(&parsed, REQUEST_INBOX_GET, bytes, sizeof(bytes)) == 0);
    assert(parsed.page_size == 0 && !parsed.has_older && parsed.status == INBOX_RESPONSE_OK); // No page.
    bytes[14] = 1;
    assert(parse_inbox_response(&parsed, REQUEST_INBOX_GET, bytes, sizeof(bytes)) == -1);
    response.has_older = true;
    assert(marshal_inbox_response(bytes, REQUEST_INBOX_GET, &response) == 0);
    response.has_older = false;
    response.page_size = UINT64_MAX;
    assert(marshal_inbox_response(bytes, REQUEST_INBOX_GET, &response) == sizeof(bytes));
    assert(parse_inbox_response(&parsed, REQUEST_INBOX_GET, bytes, sizeof(bytes)) == 0);
    assert(parsed.page_size == UINT64_MAX); // Caller applies a budget without allocating this size.

    memset(bytes, 0xa5, sizeof(bytes));
    assert(marshal_inbox_response(bytes, REQUEST_INBOX_SET_READ, &response) == 0);
    response.status = INBOX_RESPONSE_DENIED;
    assert(marshal_inbox_response(bytes, REQUEST_INBOX_GET, &response) == 0);
    response.page_size = 0;
    response.status = (InboxResponseStatus)2;
    assert(marshal_inbox_response(bytes, REQUEST_INBOX_GET, &response) == 0);
    response.status = INBOX_RESPONSE_OK;
    assert(marshal_inbox_response(bytes, REQUEST_ACCOUNT, &response) == 0);
    for (size_t i = 0; i < sizeof(bytes); i++) {
        assert(bytes[i] == 0xa5);
    }
    assert(marshal_inbox_response(NULL, REQUEST_INBOX_GET, &response) == 0);
    assert(marshal_inbox_response(bytes, REQUEST_INBOX_GET, NULL) == 0);
    assert(parse_inbox_response(NULL, REQUEST_INBOX_GET, bytes, sizeof(bytes)) == -1);
    assert(parse_inbox_response(&parsed, REQUEST_INBOX_GET, NULL, sizeof(bytes)) == -1);
}

int main(void) {
    _Static_assert(INBOX_GET_REQUEST_SIZE == 108 && INBOX_SET_READ_REQUEST_SIZE == 133,
                   "Signed inbox request wire sizes");
    KeyPair owner, other;
    assert(new_keypair(&owner) == 0 && new_keypair(&other) == 0);
    signed_request_round_trip(REQUEST_INBOX_GET, &owner);
    signed_request_round_trip(REQUEST_VOUCHER_INBOX_GET, &owner);
    signed_request_round_trip(REQUEST_INBOX_SET_READ, &owner);
    rejected_request_signing(&owner, &other);
    response_headers();
    return 0;
}
