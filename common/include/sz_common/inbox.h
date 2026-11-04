/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#pragma once

#include "sz_common/invitation.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef enum InboxKind {
    INBOX_FEED_INVITATION = 1,
    INBOX_FEED_REPLY = 2,
    INBOX_VOUCHER = 3,
} InboxKind;

typedef enum InboxReadState {
    INBOX_UNREAD = 0,
    INBOX_READ = 1,
} InboxReadState;

// kind:u16 and node-owned read:u8 precede the complete CONTACT permission.
#define INBOX_RECORD_HEADER_SIZE 3
#define INBOX_INVITATION_SIZE \
    (INBOX_RECORD_HEADER_SIZE + CONTACT_PERMISSION_SIZE + FEED_INVITATION_SIZE)
#define INBOX_REPLY_SIZE (INBOX_INVITATION_SIZE + FEED_PERMISSION_SIZE)
#define INBOX_VOUCHER_SIZE \
    (INBOX_RECORD_HEADER_SIZE + CONTACT_PERMISSION_SIZE + FEED_PERMISSION_SIZE + VOUCHER_SIZE)
#define INBOX_RECORD_MAX_SIZE INBOX_VOUCHER_SIZE
#define INBOX_BLOCK_HEADER_SIZE 22

// Client pages may own arrays of decoded messages; node storage keeps the packed representation.
// Each message includes its permissions; no shared permission records or reference counters.
typedef struct InboxRecord {
    InboxKind kind;
    InboxReadState read;
    Perm contact_permission; // Admission CONTACT issued by the receiving account to this sender.
    // REPLY: delivered content; VOUCHER: admission authorization; unused for INVITATION.
    Perm feed_permission;
    union {
        FeedInvitation invitation; // REPLY retains the original signed invitation too.
        Voucher voucher;
    };
} InboxRecord;

// Integers are big-endian. There is no generic record length or native padding.
// INVITATION: kind:2, read:1, CONTACT:138, invitation:255. Total:396.
// REPLY: kind:2, read:1, CONTACT:138, invitation:255, returned FEED:309. Total:705.
// VOUCHER: kind:2, read:1, CONTACT:138, FEED:309, voucher:285. Total:735.
// Signed permission/invitation/voucher formats are unchanged; read is outside their signatures.
// A returned FEED permission is content; its parent need not match this message's admission CONTACT.

// Caller supplies the selected kind's INBOX_*_SIZE bytes (at most INBOX_RECORD_MAX_SIZE).
// Return bytes written, or zero for invalid arguments/kinds/read state. Failure leaves output unchanged.
// Inputs must not overlap output. No allocation, signing, verification, decryption, or admission checks.
size_t marshal_inbox_record(uint8_t* out, const InboxRecord* record);

// Positive result is bytes consumed; zero needs more input; -1 means invalid input.
// Trailing records are untouched. Incomplete/invalid input leaves out unchanged; success copies fields.
// Caller buffers incomplete input, bounded by INBOX_RECORD_MAX_SIZE; parsing retains no pointers.
// Pass only bytes remaining in this block. A partial final record means a truncated/malformed block.
int parse_inbox_record(InboxRecord* out, const uint8_t* bytes, size_t size);

// Identity for duplicate lookup and read-state updates. Requires a valid parsed/constructed record.
// Hash "sz/inbox-message" (no NUL), kind:u16, then all permission and payload bytes in wire order.
// Skip the node-owned read byte; block identity/expiry are not part of message identity either.
HashT hash_inbox_record(const InboxRecord* record);

typedef struct InboxBlockHeader {
    uint64_t id; // Positive, monotonically increasing per account, persisted across restart and never reused.
    uint64_t expires_at; // UTC seconds; updated only when a new distinct message is admitted to this block.
    uint32_t payload_size; // Exactly this many encoded record bytes follow the header.
} InboxBlockHeader;

// A block view is version:u16=1, id:u64, expires_at:u64, payload_size:u32, records.
// Stored blocks append in arrival order; paged GET emits records newest first within its one block.
// All integers are big-endian. The header occupies 22 bytes and has no native padding.
// Read only the fixed header here, then parse records until payload_size bytes have been consumed.
// Readers enforce their size budgets before accepting payloads; node storage supplies the consistent view.
// Snapshot/block truncation is an error. Expiry and rollover are storage policy, not codec work.
// Empty blocks are structurally valid. Header parsing needs no payload bytes and retains no pointers.
// Marshal returns bytes written or zero; parse returns 22, zero for incomplete input, or -1 for invalid input.
// Failure leaves output unchanged. Caller provides valid non-overlapping storage of the declared size.
size_t marshal_inbox_block_header(
    uint8_t out[INBOX_BLOCK_HEADER_SIZE], const InboxBlockHeader* block
);
int parse_inbox_block_header(InboxBlockHeader* out, const uint8_t* bytes, size_t size);

#ifdef __cplusplus
}
#endif
