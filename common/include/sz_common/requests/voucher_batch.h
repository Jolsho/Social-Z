/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#pragma once
#include "sz_common/codec.h"
#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

#define VOUCHER_BATCH_HEADER_SIZE (4 + KEY_SIZE + 4)
#define VOUCHER_SUBMISSION_SIZE (CONTACT_PERMISSION_SIZE + FEED_PERMISSION_SIZE + VOUCHER_SIZE)
#define VOUCHER_BATCH_MAX_COUNT 64
#define VOUCHER_BATCH_RESPONSE_SIZE 6
#define VOUCHER_BATCH_MAX_SIZE \
    (VOUCHER_BATCH_HEADER_SIZE + VOUCHER_BATCH_MAX_COUNT * VOUCHER_SUBMISSION_SIZE + SIGNATURE_SIZE)

typedef struct VoucherBatch {
    Key owner;
    uint32_t count;
} VoucherBatch;

// The same packet is used in outgoing submissions and the recipient's separate voucher inbox.
// Loaded voucher pages may own decoded arrays; package payloads are not included.
typedef struct VoucherSubmission {
    Perm contact;
    Perm feed;
    Voucher voucher;
} VoucherSubmission;

typedef enum VoucherBatchStatus {
    VOUCHER_BATCH_QUEUED = 0,
    VOUCHER_BATCH_DENIED = 1,
    VOUCHER_BATCH_OUTBOX_FULL = 2,
} VoucherBatchStatus;

struct Request;

// Header: version:u16=1, kind:u16=QUEUE_VOUCHERS, owner:32, count:u32, all big-endian.
// Follow with exactly count submissions, then signature:64, across any host writes.
// Count is 1..64. The maximum complete signed batch occupies 51,048 encoded bytes.
// Marshal writes only the header and returns its size, or zero for an invalid kind/count.
// Caller supplies valid, non-overlapping storage; failure leaves output unchanged.
size_t marshal_voucher_batch_request(
    uint8_t out[VOUCHER_BATCH_HEADER_SIZE], const struct Request* request
);

// Submission: CONTACT:138, FEED:309, voucher:349. No packet header or extra packet signature.
// The sender node authenticates only the batch owner and applies local account/queue limits.
// The receiving node checks voucher signatures, identities, expiry, and current permission bindings.
// Codecs copy only; these per-packet checks belong to receiving-node admission.
// Marshal needs VOUCHER_SUBMISSION_SIZE bytes and returns bytes written or zero for invalid kinds.
// Parse returns consumed bytes, zero for incomplete input, or -1 for invalid record kinds/prefixes.
// Inputs must be valid and must not overlap output; failures leave output unchanged.
// No allocation or retained pointers; each call decodes one packet into caller-owned storage.
size_t marshal_voucher_submission(
    uint8_t out[VOUCHER_SUBMISSION_SIZE], const VoucherSubmission* submission
);
int parse_voucher_submission(VoucherSubmission* out, const uint8_t* bytes, size_t size);

// Hash "sz/voucher-batch" (no NUL), then the complete encoded header and submissions.
// size includes the trailing signature space, which is excluded from the digest.
// Checks the header/count and exact total size, not individual submission validity.
// Sign writes the final signature only on success and requires the matching owner key.
// Verify authenticates the claimed owner key; the sender node must also recognize it as a local account.
// Hash/sign return 0 or -1; failures leave outputs unchanged. No allocation or retained pointers.
int voucher_batch_signing_hash(HashT* out, const uint8_t* bytes, size_t size);
int sign_voucher_batch_request(uint8_t* bytes, size_t size, const SigningKey* key);
bool verify_voucher_batch_request_signature(const uint8_t* bytes, size_t size);

// Reply: version:u16=1, kind:u16=QUEUE_VOUCHERS, status:u16, all big-endian.
// QUEUED confirms durable storage of the whole batch on the sender's own node, not remote delivery.
// DENIED/FULL leave the outbox unchanged; interruption discards staging. Retry the same sealed bytes.
// Exact queued duplicates add no space and do not refresh expiry; forwarding/retries are node-owned.
size_t marshal_voucher_batch_response(
    uint8_t out[VOUCHER_BATCH_RESPONSE_SIZE], VoucherBatchStatus status
);
int parse_voucher_batch_response(
    VoucherBatchStatus* status, const uint8_t* bytes, size_t size
);

// Peer packet codes. An OFFER body is one encoded VoucherSubmission.
enum {
    PEER_VOUCHER_OFFER = 20,
    PEER_VOUCHER_OFFER_REPLY = 21,
};

typedef enum VoucherOfferStatus {
    VOUCHER_OFFER_SAVED = 0,
    VOUCHER_OFFER_RETRY = 1,
    VOUCHER_OFFER_DENIED = 2,
} VoucherOfferStatus;

#define VOUCHER_OFFER_REPLY_SIZE (1 + HASH_SIZE)

// Reply body: status:u8 followed by the hash of the exact encoded offer.
// SAVED confirms durable acceptance, including a previously accepted duplicate.
// RETRY leaves the sender's offer queued. DENIED is a permanent rejection.
// Match the reply to the expected authenticated peer and an in-flight offer.
size_t marshal_voucher_offer_reply(
    uint8_t out[VOUCHER_OFFER_REPLY_SIZE], VoucherOfferStatus status, const HashT* packet_hash
);
int parse_voucher_offer_reply(
    VoucherOfferStatus* status, HashT* packet_hash, const uint8_t* bytes, size_t size
);

#ifdef __cplusplus
}
#endif
