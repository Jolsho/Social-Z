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
#define INBOX_GET_RESPONSE_SIZE 15
#define INBOX_SUBMISSION_HEADER_SIZE 6
#define INBOX_SUBMISSION_MAX_SIZE (INBOX_SUBMISSION_HEADER_SIZE + INBOX_RECORD_MAX_SIZE + SIGNATURE_SIZE)
#define INBOX_SUBMISSION_REPLY_SIZE 6

// A delivery carries exactly one encoded InboxRecord. Its reply carries one status byte.
enum {
    PEER_INBOX_DELIVERY = 26,
    PEER_INBOX_DELIVERY_REPLY = 27,
};

typedef enum InboxDeliveryStatus {
    INBOX_DELIVERY_STORED = 0,
    INBOX_DELIVERY_DENIED = 1,
    INBOX_DELIVERY_FULL = 2,
    INBOX_DELIVERY_RETRY = 3,
} InboxDeliveryStatus;

typedef enum InboxSubmissionStatus {
    INBOX_SUBMISSION_QUEUED = 0,
    INBOX_SUBMISSION_DENIED = 1,
    INBOX_SUBMISSION_FULL = 2,
    INBOX_SUBMISSION_RETRY = 3,
} InboxSubmissionStatus;

// The sender signs the header and exact record bytes. The record names the sending account.
// Output must have room for the complete submission and must not overlap the encoded record.
size_t sign_inbox_submission(uint8_t* out, const uint8_t* record, size_t size, const SigningKey* key);
// Accepts the header alone and returns the declared complete request size, or zero on error.
size_t inbox_submission_size(const uint8_t* bytes, size_t size);
bool verify_inbox_submission_signature(const Key* sender, const uint8_t* bytes, size_t size);
void marshal_inbox_submission_reply(uint8_t out[INBOX_SUBMISSION_REPLY_SIZE], InboxSubmissionStatus status);
int parse_inbox_submission_reply(InboxSubmissionStatus* status, const uint8_t* bytes, size_t size);

// Voucher pulls return at most 64 complete packets in one block.
#define VOUCHER_INBOX_PAGE_CAP 64
#define VOUCHER_INBOX_PAGE_MAX_SIZE \
    (INBOX_BLOCK_HEADER_SIZE + VOUCHER_INBOX_PAGE_CAP * VOUCHER_SUBMISSION_SIZE)

typedef struct InboxRequest {
    Key owner;
    uint64_t before_block_id; // Zero selects newest; otherwise select the newest ID below this.
    Signature signature;
} InboxRequest;

typedef enum InboxResponseStatus {
    INBOX_RESPONSE_OK = 0,
    INBOX_RESPONSE_DENIED = 1,
} InboxResponseStatus;

typedef struct InboxResponse {
    InboxResponseStatus status;
    uint64_t page_size; // One block header and its record bytes, or zero if absent.
    bool has_older; // Older blocks existed when this page's view was captured.
} InboxResponse;

struct Request;

// Requests begin version:u16=1, kind:u16, owner:32; all integers are big-endian.
// Then before_block_id:u64 and signature:64.
// INBOX_GET and VOUCHER_INBOX_GET have distinct signed kinds and each return one newest-first block.
// Marshal needs INBOX_GET_REQUEST_SIZE bytes and returns that size, or zero for an invalid kind.
// Inputs are valid and do not overlap output. Failure leaves output unchanged; no allocation/signing.
size_t marshal_inbox_request(uint8_t* out, const struct Request* request);

// Sign H("sz/inbox-request" || complete canonical request before its signature), excluding NUL.
// Signing requires the matching owner's key.
// Hash/sign return 0 or -1 and leave output unchanged on failure. Verification checks the claimed owner.
// Node handlers must also check local account eligibility, owner scope, and transport freshness/replay rules.
// Signatures authenticate request contents; they do not encrypt replies or establish a transport session.
int inbox_request_signing_hash(HashT* out, const struct Request* request);
int sign_inbox_request(struct Request* request, const SigningKey* key);
bool verify_inbox_request_signature(const struct Request* request);

#ifdef __cplusplus
}
#endif
