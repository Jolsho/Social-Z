/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#pragma once
#include "sz_common/codec.h"

#ifdef __cplusplus
extern "C" {
#endif

#define PACKAGE_FETCH_MAX_COUNT 64
#define PACKAGE_FETCH_REQUEST_MAX_SIZE \
    (4 + KEY_SIZE + 4 + PACKAGE_FETCH_MAX_COUNT * HASH_SIZE + SIGNATURE_SIZE)
#define PACKAGE_FETCH_INITIAL_HEADER_SIZE 10
#define PACKAGE_FETCH_INITIAL_MAX_SIZE \
    (PACKAGE_FETCH_INITIAL_HEADER_SIZE + 2 * PACKAGE_FETCH_MAX_COUNT)
#define PACKAGE_FETCH_COMPLETION_SIZE 4
#define PACKAGE_FETCH_RESPONSE_MAX_SIZE \
    (PACKAGE_FETCH_INITIAL_MAX_SIZE + PACKAGE_FETCH_MAX_COUNT * PACKAGE_FETCH_COMPLETION_SIZE)

// FETCH_PACKAGES uses Request.data.hash_batch and the existing marshal/sign/parse helpers.
// Wire: version:u16=1, kind:u16, owner:32, count:u32, voucher hashes:32 each, signature:64.
// Count is 1..64. References are hash_voucher(), not package hashes or hashes of full inbox packets.
// Resolve only within the verified local owner's voucher inbox or retained accepted-job metadata.
// The node must check account eligibility, recipient identity, current authorization, and quota.
// Before acknowledging PENDING, persist the job and its authorization snapshot/reference so it
// survives client disconnect and inbox expiry. Signed expiry and revocation still govern transfers.
// Coalesce jobs by recipient owner + package hash; repeated references do not initiate another transfer.

typedef enum PackageFetchBatchStatus {
    PACKAGE_FETCH_BATCH_ACCEPTED = 0,
    PACKAGE_FETCH_BATCH_DENIED = 1,
} PackageFetchBatchStatus;

typedef enum PackageFetchItemStatus {
    // Ciphertext matching the voucher's hash/size is verified and durable in the recipient's space.
    PACKAGE_FETCH_STORED = 0,
    PACKAGE_FETCH_PENDING = 1, // A new or existing durable fetch job will attempt delivery.
    PACKAGE_FETCH_DENIED = 2, // No new work admitted for this item; other items may succeed.
    PACKAGE_FETCH_FAILED = 3, // Terminal failure after admission; keep the feed reference for retry.
} PackageFetchItemStatus;

typedef struct PackageFetchResponse {
    PackageFetchBatchStatus status;
    uint32_t count;
    PackageFetchItemStatus items[PACKAGE_FETCH_MAX_COUNT]; // Request order, including repeated hashes.
} PackageFetchResponse;

// The original response stays open: initial results, then one completion for each PENDING index.
// Initial: version:u16=1, kind:u16=FETCH_PACKAGES, batch status:u16, count:u32, item statuses:u16.
// ACCEPTED has exactly one item result per request hash. DENIED has count=0 and admits no work.
// Unknown/expired references and admission failures use per-item DENIED in an otherwise valid batch.
// Initial items may be STORED, PENDING, or DENIED, never FAILED.
// STORED/DENIED are terminal. Pending items finish as STORED/FAILED, in any order.
// No separate subscription or end marker: finish when no items remain pending, including immediately
// after an initial denial or an initial snapshot with no pending items. The node then ends the response.
// A disconnect interrupts reporting; accepted durable jobs continue without this response connection.
// Lost replies may follow accepted work; retry the same references and reuse stored copies or jobs.
// Marshal needs INITIAL_HEADER_SIZE + 2*count bytes, returning bytes written or zero for invalid fields.
// Parse takes only the initial frame and the originating request count; return 0 or -1.
// Both leave output unchanged on failure, allocate nothing, and retain no input pointers.
// Input and output storage must not overlap. Assemble host fragments before parsing; truncation/trailing bytes fail.
size_t marshal_package_fetch_initial(uint8_t* out, const PackageFetchResponse* response);
int parse_package_fetch_initial(
    PackageFetchResponse* out, uint32_t expected_count, const uint8_t* bytes, size_t size
);

typedef struct PackageFetchCompletion {
    uint16_t index; // Zero-based index into the original request, not a package hash.
    PackageFetchItemStatus status; // STORED or FAILED only.
} PackageFetchCompletion;

// Completion: index:u16, status:u16, big-endian. No repeated version/kind/hash in this response context.
// Emit exactly once for each initially pending index, even when repeated references share one node job.
// Marshal needs COMPLETION_SIZE bytes; return bytes written or zero for an invalid index/status.
// Parse one complete frame; reject out-of-range indices, nonterminal statuses, or an already terminal item.
// progress is the initial response with earlier completions applied by the caller; parsing leaves it unchanged.
// On success, the caller sets progress.items[out->index] = out->status, then checks for remaining PENDING items.
// Assemble host fragments before calling; codecs copy fields, allocate nothing, and preserve output on error.
// A response ending while any item is PENDING is interrupted, not a successfully finished batch.
// Inputs and outputs must not overlap. FAILED does not declare the package permanently unavailable.
size_t marshal_package_fetch_completion(uint8_t* out, const PackageFetchCompletion* completion);
int parse_package_fetch_completion(
    PackageFetchCompletion* out, const PackageFetchResponse* progress,
    const uint8_t* bytes, size_t size
);

#ifdef __cplusplus
}
#endif
