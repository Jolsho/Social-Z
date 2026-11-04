/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "sz_common/requests/requests.h"
#include "sz_common/crypto.h"
#include "sz_common/hash.h"

int inbox_request_signing_hash(HashT* out, const Request* request) {
    if (!out || !request) {
        return -1;
    }
    uint8_t bytes[INBOX_SET_READ_REQUEST_SIZE];
    size_t size = marshal_inbox_request(bytes, request);
    if (!size) {
        return -1;
    }

    static const uint8_t domain[] = "sz/inbox-request";
    Hasher hasher = new_hasher();
    hash_update(&hasher, domain, sizeof(domain) - 1);
    hash_update(&hasher, bytes, size - SIGNATURE_SIZE);
    *out = hash_finalize(&hasher);
    return 0;
}

int sign_inbox_request(Request* request, const SigningKey* key) {
    HashT hash;
    Signature signature;
    if (!key || inbox_request_signing_hash(&hash, request) != 0 ||
        sign_hash(key, &signature, &hash) != 0 ||
        !valid_signature(&request->data.inbox.owner, &signature, &hash)) {
        return -1;
    }
    request->data.inbox.signature = signature;
    return 0;
}

bool verify_inbox_request_signature(const Request* request) {
    HashT hash;
    return inbox_request_signing_hash(&hash, request) == 0 &&
        valid_signature(&request->data.inbox.owner, &request->data.inbox.signature, &hash);
}
