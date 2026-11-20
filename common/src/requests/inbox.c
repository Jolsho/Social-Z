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
    uint8_t bytes[INBOX_GET_REQUEST_SIZE];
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

static HashT inbox_submission_hash(const uint8_t* bytes, size_t size) {
    static const uint8_t domain[] = "sz/queue-inbox";
    Hasher hasher = new_hasher();
    hash_update(&hasher, domain, sizeof(domain) - 1);
    hash_update(&hasher, bytes, size);
    return hash_finalize(&hasher);
}

size_t sign_inbox_submission(uint8_t* out, const uint8_t* record, size_t size, const SigningKey* key) {
    if (!out || !record || !key || (size != INBOX_INVITATION_SIZE && size != INBOX_REPLY_SIZE)) {
        return 0;
    }

    const uint8_t header[] = {0, 1, 0, REQUEST_QUEUE_INBOX, (uint8_t)(size >> 8), (uint8_t)size};
    memcpy(out, header, sizeof(header));
    memcpy(out + sizeof(header), record, size);
    size_t signed_size = sizeof(header) + size;
    HashT hash = inbox_submission_hash(out, signed_size);
    Signature signature;
    if (sign_hash(key, &signature, &hash) != 0) {
        return 0;
    }
    memcpy(out + signed_size, signature.b, SIGNATURE_SIZE);
    return signed_size + SIGNATURE_SIZE;
}

size_t inbox_submission_size(const uint8_t* bytes, size_t size) {
    if (!bytes || size < INBOX_SUBMISSION_HEADER_SIZE || bytes[0] || bytes[1] != 1 ||
        bytes[2] || bytes[3] != REQUEST_QUEUE_INBOX) {
        return 0;
    }
    size_t record_size = ((size_t)bytes[4] << 8) | bytes[5];
    if (record_size != INBOX_INVITATION_SIZE && record_size != INBOX_REPLY_SIZE) {
        return 0;
    }
    return INBOX_SUBMISSION_HEADER_SIZE + record_size + SIGNATURE_SIZE;
}

bool verify_inbox_submission_signature(const Key* sender, const uint8_t* bytes, size_t size) {
    size_t total = inbox_submission_size(bytes, size);
    if (!sender || !total || total != size) {
        return false;
    }

    size_t signed_size = size - SIGNATURE_SIZE;
    HashT hash = inbox_submission_hash(bytes, signed_size);
    Signature signature;
    memcpy(signature.b, bytes + signed_size, SIGNATURE_SIZE);
    return valid_signature(sender, &signature, &hash);
}

void marshal_inbox_submission_reply(uint8_t out[INBOX_SUBMISSION_REPLY_SIZE], InboxSubmissionStatus status) {
    const uint8_t header[] = {0, 1, 0, REQUEST_QUEUE_INBOX, 0, (uint8_t)status};
    memcpy(out, header, sizeof(header));
}

int parse_inbox_submission_reply(InboxSubmissionStatus* status, const uint8_t* bytes, size_t size) {
    if (!status || !bytes || size != INBOX_SUBMISSION_REPLY_SIZE || bytes[0] || bytes[1] != 1 ||
        bytes[2] || bytes[3] != REQUEST_QUEUE_INBOX || bytes[4] || bytes[5] > INBOX_SUBMISSION_RETRY) {
        return -1;
    }
    *status = (InboxSubmissionStatus)bytes[5];
    return 0;
}
