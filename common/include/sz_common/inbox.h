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
    INBOX_PERMISSION = 4,
} InboxKind;

#define INBOX_INVITATION_SIZE (2 + HASH_SIZE + FEED_INVITATION_SIZE)
#define INBOX_REPLY_SIZE (INBOX_INVITATION_SIZE + HASH_SIZE)
#define INBOX_VOUCHER_SIZE (2 + VOUCHER_SIZE)
#define INBOX_CONTACT_PERMISSION_SIZE (2 + CONTACT_PERMISSION_SIZE)
#define INBOX_FEED_PERMISSION_SIZE (2 + FEED_PERMISSION_SIZE)
#define INBOX_RECORD_MAX_SIZE INBOX_REPLY_SIZE

// Temporary decoded value: the union shares one payload area sized for its largest member.
// Keep the inbox as packed encoded bytes and retain hashes/offsets in the index, not decoded arrays.
typedef struct InboxRecord {
    InboxKind kind;
    HashT authorization_hash; // INVITATION and REPLY: CONTACT permission admitting the message.
    union {
        FeedInvitation invitation;
        struct {
            FeedInvitation invitation;
            HashT permission_hash; // The FEED permission being delivered, stored in another record.
        } reply;
        Voucher voucher; // Its signed permission_hash already supplies its admission reference.
        Perm permission; // A retained CONTACT or FEED permission; identity is hash_perm().
    };
} InboxRecord;

// Each record starts with kind:u16 big-endian. There is no generic length or native padding.
// INVITATION: authorization_hash:32, then the original signed invitation:255. Total:289.
// REPLY: authorization_hash:32, invitation:255, delivered permission_hash:32. Total:321.
// VOUCHER: canonical signed voucher:285, including its own admission hash. Total:287.
// PERMISSION: canonical CONTACT:138 or FEED:309, including its signature. Total:140 or 311.
// Signed permission/invitation/voucher formats are unchanged; only inbox storage uses references.

// Caller supplies the selected kind's INBOX_*_SIZE bytes (at most INBOX_RECORD_MAX_SIZE).
// Return bytes written, or zero for invalid arguments/kinds. Failure leaves output unchanged.
// Inputs must not overlap output. No allocation, signature verification, or reference lookup.
size_t marshal_inbox_record(uint8_t* out, const InboxRecord* record);

// Parse one record: positive result is bytes consumed; zero needs more input; -1 means invalid input.
// Stop the batch on unknown/invalid kind rather than guessing its length; do not remove that entry.
// Trailing records are untouched. Incomplete/invalid input leaves out unchanged; success copies all bytes.
// The caller buffers incomplete input for retry; parsing itself retains no pointers.
// At end of the batch, incomplete remaining bytes mean a truncated record.
// References may point to records elsewhere in the blob; their resolution and authorization are caller work.
int parse_inbox_record(InboxRecord* out, const uint8_t* bytes, size_t size);

// Identity used by the hash-to-offset index. Requires a valid parsed or constructed record.
// PERMISSION uses hash_perm(), matching signed references and the registration protocol.
// Messages hash "sz/inbox-message" (no NUL) followed by their complete encoded inbox record.
// Thus changing an admission reference or delivered permission reference changes message identity.
HashT hash_inbox_record(const InboxRecord* record);

#ifdef __cplusplus
}
#endif
