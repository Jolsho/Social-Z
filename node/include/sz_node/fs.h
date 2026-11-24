/*
 * Copyright (c) 2026 Jolsho
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#pragma once
#include "sz_node/actor.h"
#include "sz_common/requests/voucher_batch.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct FSInboxLimits {
    uint64_t contact_bytes;
    uint64_t account_bytes;
    uint64_t total_bytes;
    uint64_t contact_messages;
} FSInboxLimits;

typedef struct FSConfig {
    size_t      msgs_cap;
    size_t      map_size;
    size_t      concurrent_sessions;
    uint64_t    allotted_space;
    const char* data_dir; // Optional base directory. NULL uses the node's normal data path.
    uint64_t    max_put_bytes; // Zero uses the 8 GiB default.
    Key         peer_key; // Public identity for account responses and voucher redemption.
    FSInboxLimits inbox_limits; // Zero fields use the ordinary inbox defaults.
} FSConfig;

typedef enum FSAccountEnrollResult {
    FS_ACCOUNT_ENROLLED,
    FS_ACCOUNT_EXISTS,
    FS_ACCOUNT_ERROR,
} FSAccountEnrollResult;

// Local enrollment. Run before starting FS for the same data directory.
FSAccountEnrollResult fs_enroll_account(const char* data_dir, const char* username, const Key* key);

// Internal storage messages. One active blob request per actor and nonzero Msg.id.
// REQUEST carries one complete shared request header. PUT then receives raw DATA and END.
// GET sends a shared reply header and ciphertext, then raw ciphertext for each NEXT.
// NEXT returns the sent buffer to FS and requests the prefetched chunk. Return the final
// buffer with NEXT as well to close the read. ABORT cancels and can return a held chunk.
// FS takes ownership of buffers sent with NEXT or ABORT. Their acknowledgements have no buffer.
// A missing blob returns the shared GET status in REPLY.
// Reliable input returns preserve the id. Their code is the reply code if a reply follows,
// or the original input code when the buffer return is the only acknowledgement.
// REPLY ends the request. It contains the shared PUT or GET reply, or no body for DELETE.
// MORE carries a nonfinal GET chunk. FAILED is a terminal actor error with no wire body.
// DENIED means the owner or signature for DELETE was rejected.
// ACCOUNT requests use REQUEST. REPLY carries the complete account response body.
// ACCOUNT_MISSING means the username or its encrypted header is absent.
// PERMISSION_BATCH carries the complete signed request. REPLY carries its batch status.
// VOUCHER_BATCH carries the complete signed outbox request. REPLY carries its queue status.
typedef enum FSBlobMessage {
    FS_BLOB_REQUEST = 100,
    FS_BLOB_DATA,
    FS_BLOB_END,
    FS_BLOB_NEXT,
    FS_BLOB_ABORT,
    FS_BLOB_REPLY,
    FS_BLOB_MORE,
    FS_BLOB_FAILED,
    FS_BLOB_DENIED,
    FS_ACCOUNT_MISSING,
    FS_PERMISSION_BATCH,
    FS_VOUCHER_BATCH,
    FS_VOUCHER_INBOX_GET,
    FS_VOUCHER_INBOX_ACK,
    FS_INBOX_GET,
    FS_QUEUE_INBOX,

    // Internal P2P requests and replies use codes outside the peer packet's int16_t range.
    FS_OUTBOX_PULL = 65536,
    FS_OUTBOX_UPDATE,
    FS_OUTBOX_REPLY,
    FS_OUTBOX_FAILED,
    FS_VOUCHER_OFFER,
    FS_VOUCHER_OFFER_REPLY,
    FS_VOUCHER_OFFER_FAILED,
    // Reliable P2P request with one encoded Voucher. Replies carry only ciphertext.
    // Continue with FS_BLOB_NEXT and cancel with FS_BLOB_ABORT.
    FS_VOUCHER_REDEEM,
    FS_VOUCHER_REDEEM_BUSY,
    FS_VOUCHER_REDEEM_MISSING,
    // STAGE carries FSVoucherID. STAGED returns the saved voucher. Write with DATA,
    // then END with the final chunk. STORED confirms a verified, durable blob.
    FS_VOUCHER_STAGE,
    FS_VOUCHER_STAGED,
    FS_VOUCHER_STORED,
    FS_REDEMPTION_PULL,
    FS_REDEMPTION_PAGE,
    FS_REDEMPTION_UPDATE,
    FS_REDEMPTION_UPDATED,
    FS_REDEMPTION_FAILED,
    FS_INBOX_DELIVERY,
    FS_INBOX_DELIVERY_REPLY,
    FS_VOUCHER_REVOKED, // Unsolicited notice with the canceled write's FSVoucherID.
    FS_VOUCHER_SOURCE_DELETED, // Unsolicited notice with the canceled read's voucher digest.
} FSBlobMessage;

// Internal offer: authenticated source node key followed by one encoded submission.
// REPLY carries a peer voucher reply body. FAILED has no body.
#define FS_VOUCHER_OFFER_SIZE (KEY_SIZE + VOUCHER_SUBMISSION_SIZE)

typedef struct FSOutboxID {
    Key owner;
    HashT packet_hash;
} FSOutboxID;

typedef struct FSVoucherID {
    Key recipient;
    HashT packet_hash;
} FSVoucherID;

#define FS_REDEMPTION_PAGE_CAP 8

typedef struct FSRedemptionPull {
    FSVoucherID after; // Resume strictly after the last scanned key. Zero starts at the beginning.
    uint8_t limit;
} FSRedemptionPull;

typedef struct FSRedemptionPage {
    FSVoucherID next;
    uint8_t count;
    bool more;
} FSRedemptionPage;

typedef struct FSRedemptionEntry {
    FSVoucherID id;
    Key source_peer;
    HashT package_label; // Voucher digest in the recipient's account.
    uint64_t expires_at;
} FSRedemptionEntry;

typedef struct FSRedemptionUpdate {
    FSVoucherID id;
    uint64_t retry_at; // UTC seconds, or zero to discard this pending entry.
} FSRedemptionUpdate;

#define FS_OUTBOX_PAGE_CAP 8

// Start at the first owner with a zero cursor and next_owner set.
// Otherwise seek past that owner, or continue after the cursor within the same owner.
typedef struct FSOutboxPull {
    FSOutboxID after;
    uint8_t limit;
    bool next_owner;
    bool include_inbox;
} FSOutboxPull;

// A page covers one owner. An empty page can still have a nonzero cursor and more rows.
typedef struct FSOutboxPage {
    FSOutboxID next;
    uint8_t more;
    uint8_t count;
} FSOutboxPage;

typedef struct FSOutboxEntry {
    FSOutboxID id;
    Key recipient;
    uint64_t expires_at;
    uint16_t packet_size; // Encoded record bytes without the local submission signature.
    bool local_recipient; // The account is enrolled in this node's storage.
    uint8_t packet[VOUCHER_SUBMISSION_SIZE];
} FSOutboxEntry;

// A reliable UPDATE carries one outcome. Zero removes the entry. Otherwise defer until UTC seconds
// or remove a voucher whose retry budget has been used.
// REPLY has no body and confirms a durable update. An absent ID is a successful no-op.
typedef struct FSOutboxUpdate {
    FSOutboxID id;
    uint64_t retry_at;
} FSOutboxUpdate;

ActorThread* start_fs(Actor* actor, FSConfig* conf);

#ifdef __cplusplus
}
#endif
