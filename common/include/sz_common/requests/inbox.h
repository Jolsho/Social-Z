/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#pragma once
#include "sz_common/inbox.h"
#include "sz_common/requests/voucher_batch.h"
#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

#define INBOX_GET_REQUEST_SIZE (4 + KEY_SIZE + 8 + SIGNATURE_SIZE)
#define INBOX_SET_READ_REQUEST_SIZE (4 + KEY_SIZE + HASH_SIZE + 1 + SIGNATURE_SIZE)
#define INBOX_GET_RESPONSE_SIZE 15
#define INBOX_SET_READ_RESPONSE_SIZE 6

// Voucher pulls return at most 64 complete packets in one block.
#define VOUCHER_INBOX_PAGE_CAP 64
#define VOUCHER_INBOX_PAGE_MAX_SIZE \
    (INBOX_BLOCK_HEADER_SIZE + VOUCHER_INBOX_PAGE_CAP * VOUCHER_SUBMISSION_SIZE)

typedef struct InboxRequest {
    Key owner;
    uint64_t before_block_id; // GET only: zero selects newest; otherwise select the newest ID below this.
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
    uint64_t page_size; // Either GET: one block header and its record bytes, or zero if absent.
    bool has_older; // GET only: older blocks existed when this page's view was captured.
} InboxResponse;

struct Request;

// Requests begin version:u16=1, kind:u16, owner:32; all integers are big-endian.
// GET adds before_block_id:u64, then signature:64.
// SET_READ adds message_hash:32, read:u8 (0/1), then signature:64.
// INBOX_GET and VOUCHER_INBOX_GET have distinct signed kinds and each return one newest-first block.
// Marshal needs the selected kind's declared size. It returns bytes written, or zero for invalid kind/read.
// Inputs are valid and do not overlap output. Failure leaves output unchanged; no allocation/signing.
size_t marshal_inbox_request(uint8_t* out, const struct Request* request);

// Sign H("sz/inbox-request" || complete canonical request before its signature), excluding NUL.
// Only the two inbox GET kinds and SET_READ are supported; signing requires the matching owner's key.
// Hash/sign return 0 or -1 and leave output unchanged on failure. Verification checks the claimed owner.
// Node handlers must also check local account eligibility, owner scope, and transport freshness/replay rules.
// Signatures authenticate request contents; they do not encrypt replies or establish a transport session.
int inbox_request_signing_hash(HashT* out, const struct Request* request);
int sign_inbox_request(struct Request* request, const SigningKey* key);
bool verify_inbox_request_signature(const struct Request* request);

#ifdef __cplusplus
}
#endif
