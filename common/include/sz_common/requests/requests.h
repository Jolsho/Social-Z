/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#pragma once
#include "sz_common/codec.h"
#include "sz_common/requests/blob.h"
#include "sz_common/requests/hash_batch.h"
#include "sz_common/requests/voucher_batch.h"
#include "sz_common/requests/inbox.h"

#ifdef __cplusplus
extern "C" {
#endif

#define ACCOUNT_USERNAME_MAX 64
#define ACCOUNT_REQUEST_HEADER_SIZE 6
#define ENCRYPTED_ACCOUNT_HEADER_SIZE 238
#define ACCOUNT_RESPONSE_METADATA_SIZE (72 + KEY_SIZE)
#define ACCOUNT_RESPONSE_SIZE (ACCOUNT_RESPONSE_METADATA_SIZE + ENCRYPTED_ACCOUNT_HEADER_SIZE)
#define REQUEST_HEADER_SIZE 4
#define HASH_BATCH_HEADER_SIZE (REQUEST_HEADER_SIZE + KEY_SIZE + sizeof(uint32_t))
#define HASH_BATCH_REQUEST_BASE_SIZE (HASH_BATCH_HEADER_SIZE + SIGNATURE_SIZE)
// A complete permission request fits in one node buffer.
#define PERMISSION_BATCH_MAX_COUNT 2040
#define PERMISSION_BATCH_MAX_SIZE (HASH_BATCH_REQUEST_BASE_SIZE + PERMISSION_BATCH_MAX_COUNT * HASH_SIZE)
#define BLOB_GET_REQUEST_SIZE (REQUEST_HEADER_SIZE + KEY_SIZE + HASH_SIZE)
#define BLOB_DELETE_REQUEST_SIZE (BLOB_GET_REQUEST_SIZE + SIGNATURE_SIZE)
#define BLOB_PUT_REQUEST_SIZE (BLOB_DELETE_REQUEST_SIZE + HASH_SIZE + 8)
#define BLOB_PUT_RESPONSE_SIZE 6
#define BLOB_DELETE_RESPONSE_SIZE 6
#define BLOB_GET_RESPONSE_SIZE 6
#define BLOB_GET_HEADER_SIZE (BLOB_GET_RESPONSE_SIZE + HASH_SIZE + 8)
#define HASH_BATCH_RESPONSE_SIZE 6

// Client mutations require a signature verified under the claimed owner's key.
// Nodes must also check local account eligibility and scope storage to that verified owner.
// Parsing alone does not authorize a write, deletion, permission edit, or outbox insertion.
typedef enum RequestKind {
    REQUEST_ACCOUNT = 1,
    REQUEST_BLOB_GET = 2,
    REQUEST_BLOB_PUT = 3,
    REQUEST_BLOB_DELETE = 4,
    REQUEST_NEW_PERMISSIONS = 5,
    REQUEST_PUBLISH_VOUCHERS = 6,
    REQUEST_REVOKE_PERMISSIONS = 7,
    REQUEST_QUEUE_VOUCHERS = 8,
    REQUEST_INBOX_GET = 9,
    REQUEST_VOUCHER_INBOX_GET = 11,
    REQUEST_VOUCHER_INBOX_ACK = 12,
    REQUEST_QUEUE_INBOX = 13,
} RequestKind;

typedef struct Request {
    RequestKind kind;
    union {
        char username[ACCOUNT_USERNAME_MAX + 1];
        BlobRequest blob;
        HashBatch hash_batch;
        VoucherBatch voucher_batch;
        InboxRequest inbox;
    } data;
} Request;

/* Every request starts with version:u16=1 and kind:u16, both big-endian.
 * ACCOUNT: username length:u16, then username bytes.
 * Successful account replies carry account metadata followed by raw encrypted header bytes.
 * BLOB_GET: owner:32, label:32.
 * BLOB_DELETE: owner:32, label:32, signature:64.
 * BLOB_PUT: owner:32, label:32, ciphertext_hash:32, ciphertext_size:u64, signature:64.
 * The PUT header is followed by exactly ciphertext_size raw bytes in the same logical request.
 * Host write boundaries do not add wire fields; ciphertext_size must be nonzero.
 * NEW_PERMISSIONS / REVOKE_PERMISSIONS: owner:32, count:u32, hashes:32 each, signature:64.
 * PUBLISH_VOUCHERS: owner:32, count:u32, expires:u64, hashes:32 each, signature:64.
 * Voucher expiry is one UTC timestamp in seconds for the complete batch, encoded big-endian.
 * QUEUE_VOUCHERS: owner:32, count:u32, then count CONTACT + FEED + voucher submissions, signature:64.
 * This queues outgoing packets on the sender's node; PUBLISH_VOUCHERS only publishes hashes.
 * INBOX_GET: owner:32, before_block_id:u64, signature:64.
 * VOUCHER_INBOX_GET uses the same fields for the separate voucher inbox.
 * VOUCHER_INBOX_ACK: owner:32, count:u32, voucher hashes:32 each, signature:64.
 * ACK removes only ready vouchers in that owner's queue; it neither redeems nor deletes packages.
 * QUEUE_INBOX: record_size:u16, one InboxRecord, then the sending account's signature.
 */
typedef struct AccountResponseMetadata {
    Key account;
    HashT hash;
    Key peer_key;
    uint32_t size;
} AccountResponseMetadata;

typedef enum BlobPutStatus {
    BLOB_PUT_STORED = 0,
    BLOB_PUT_REJECTED = 1,
} BlobPutStatus;

typedef enum BlobGetStatus {
    BLOB_GET_NOT_FOUND = 1,
    BLOB_GET_PENDING = 2,
} BlobGetStatus;

// An absent or pending blob replies with version:u16=1, kind:u16=BLOB_GET, status:u16.
// Both statuses end this lookup and must precede any blob bytes. Unknown statuses are rejected.
// PENDING means an accepted node fetch exists for this owner/label; retry retrieval later.
// NOT_FOUND means neither a stored blob nor a pending fetch exists.
// Transport and authorization errors are separate.
size_t marshal_blob_get_response(uint8_t out[BLOB_GET_RESPONSE_SIZE], BlobGetStatus status);
int parse_blob_get_response(BlobGetStatus* status, const uint8_t* bytes, size_t size);

// A successful stream starts with version:u16=1, kind:u16=BLOB_GET, status:u16=0,
// hash:32 and size:u64, all integers big-endian. Raw ciphertext follows.
void marshal_blob_get_header(uint8_t out[BLOB_GET_HEADER_SIZE], const HashT* hash, uint64_t size);
int parse_blob_get_header(HashT* hash, uint64_t* size, const uint8_t* bytes, size_t length);

// Reply: version:u16=1, kind:u16=BLOB_PUT, status:u16, all big-endian.
// STORED confirms exact length/hash validation and completed storage, not transport receipt.
// REJECTED leaves the previous blob unchanged. Interrupted uploads discard staging.
// The host routes the complete reply to the originating request context.
size_t marshal_blob_put_response(uint8_t out[BLOB_PUT_RESPONSE_SIZE], BlobPutStatus status);
// Reject unknown status, prefix, truncation, or trailing bytes; leave status unchanged on error.
int parse_blob_put_response(BlobPutStatus* status, const uint8_t* bytes, size_t size);

// Reply: version:u16=1, kind:u16=BLOB_DELETE, status:u16=0, all big-endian.
// Confirms the owner-scoped label is absent, including a retry after an earlier deletion.
size_t marshal_blob_delete_response(uint8_t out[BLOB_DELETE_RESPONSE_SIZE]);
int parse_blob_delete_response(const uint8_t* bytes, size_t size);

typedef enum HashBatchStatus {
    HASH_BATCH_APPLIED = 0,
    HASH_BATCH_REJECTED = 1,
} HashBatchStatus;

// Reply: version:u16=1, original request kind:u16, status:u16, all big-endian.
// APPLIED confirms the whole batch; REJECTED means no changes were applied.
// Duplicate registrations and revocations of absent hashes are successful no-ops.
// VOUCHER_INBOX_ACK uses hash_voucher() IDs; absent/expired/already acknowledged IDs are no-ops.
// APPLIED confirms durable ready-entry removal and records live voucher acknowledgments.
size_t marshal_hash_batch_response(
    uint8_t out[HASH_BATCH_RESPONSE_SIZE], RequestKind kind, HashBatchStatus status
);
// Check the expected kind as well as the status; leave output unchanged on failure.
int parse_hash_batch_response(
    HashBatchStatus* status, RequestKind expected, const uint8_t* bytes, size_t size
);

// Inbox reply: version:u16=1, original kind:u16, status:u16, all big-endian.
// Either inbox GET adds page_size:u64 and has_older:u8 (0/1), then one consistent newest-first block.
// Message blocks contain InboxRecord entries; voucher blocks contain fixed VoucherSubmission packets.
// The cursor is signed; ID zero selects newest. Expired gaps are skipped by the node.
// An empty page or DENIED reply has zero size and has_older=0.
// Readers enforce byte budgets and exact payload length; host write boundaries add no fields.
// Marshal needs the selected response size; returns bytes written or zero for invalid fields/kind.
// Parse takes only the fixed header, checks the expected kind, and returns 0 or -1.
// Both preserve output on failure and allocate nothing; input/output must not overlap.
size_t marshal_inbox_response(uint8_t* out, RequestKind kind, const InboxResponse* response);
int parse_inbox_response(
    InboxResponse* out, RequestKind expected, const uint8_t* bytes, size_t size
);

size_t account_username_size(const char* username);

// Marshal into caller-owned storage of the declared size; no allocation or sending.
size_t marshal_account_request( uint8_t out[6 + ACCOUNT_USERNAME_MAX], const char* username);

// Supply storage for the selected kind (at most BLOB_PUT_REQUEST_SIZE).
// Returns bytes written, or zero for an unsupported kind or zero PUT size.
// Does not sign or allocate.
// Arguments must be valid and output must not overlap the request.
size_t marshal_blob_request(uint8_t* out, const Request* request);

// Supply BASE_SIZE + count * HASH_SIZE bytes, plus eight expiry bytes for vouchers.
// Hashes and output must not overlap; no signing, allocation, or sending occurs here.
// Returns bytes written, or zero for an unsupported kind or unrepresentable size.
size_t marshal_hash_batch_request(uint8_t* out, const Request* request);

// Dispatch a complete request header by its prefix and copy its fields into caller storage.
// For PUT, pass only the fixed header; transfer the following ciphertext separately.
// For QUEUE_VOUCHERS, pass only its fixed header.
// Receive count submissions and the batch signature separately.
// QUEUE_INBOX uses inbox_submission_size() and verify_inbox_submission_signature().
// Usernames are NUL-terminated. Failures leave output unchanged.
// Input must not overlap output or its hash storage; no input pointers are retained.
// Parsing checks structure only; verify signatures separately, including for inbox GET.
// For hash batches, initialize data.hash_batch.hashes and capacity before calling.
// Hashes are copied into that storage; insufficient capacity leaves output unchanged.
int parse_request(Request* out, const uint8_t* bytes, size_t size);

// After version and kind: account key, ciphertext hash, node peer key, and big-endian size:u32.
void marshal_account_response_metadata(
    uint8_t out[ACCOUNT_RESPONSE_METADATA_SIZE],
    const AccountResponseMetadata* metadata
);
int parse_account_response_metadata(
    AccountResponseMetadata* out,
    const uint8_t* bytes,
    size_t size
);

#ifdef __cplusplus
}
#endif
