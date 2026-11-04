/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#pragma once
#include "sz_common/inbox.h"
#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

#define INBOX_GET_REQUEST_SIZE (4 + KEY_SIZE + SIGNATURE_SIZE)
#define INBOX_SET_READ_REQUEST_SIZE (INBOX_GET_REQUEST_SIZE + HASH_SIZE + 1)
#define INBOX_GET_RESPONSE_SIZE 14
#define INBOX_SET_READ_RESPONSE_SIZE 6

typedef struct InboxRequest {
    Key owner;
    HashT message_hash; // SET_READ only; message identity excludes the read flag.
    InboxReadState read; // SET_READ only, encoded as one byte.
    Signature signature;
} InboxRequest;

typedef enum InboxResponseStatus {
    INBOX_RESPONSE_OK = 0,
    INBOX_RESPONSE_DENIED = 1,
} InboxResponseStatus;

typedef struct InboxResponse {
    InboxResponseStatus status;
    uint64_t snapshot_size; // GET success only; includes all block headers and record bytes.
} InboxResponse;

struct Request;

// Requests begin version:u16=1, kind:u16, owner:32; all integers are big-endian.
// GET ends with signature:64. SET_READ adds message_hash:32, read:u8 (0/1), then signature:64.
// Marshal needs the selected kind's declared size. It returns bytes written, or zero for invalid kind/read.
// Inputs are valid and do not overlap output. Failure leaves output unchanged; no allocation/signing.
size_t marshal_inbox_request(uint8_t* out, const struct Request* request);

// Sign H("sz/inbox-request" || complete canonical request before its signature), excluding NUL.
// Only GET and SET_READ are supported; signing requires the matching owner's secret key.
// Hash/sign return 0 or -1 and leave output unchanged on failure. Verification checks the claimed owner.
// Node handlers must also check local account eligibility, owner scope, and transport freshness/replay rules.
// Signatures authenticate request contents; they do not encrypt replies or establish a transport session.
int inbox_request_signing_hash(HashT* out, const struct Request* request);
int sign_inbox_request(struct Request* request, const SigningKey* key);
bool verify_inbox_request_signature(const struct Request* request);

#ifdef __cplusplus
}
#endif
