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

#define INBOX_INVITATION_SIZE (2 + FEED_INVITATION_SIZE)
#define INBOX_REPLY_SIZE (INBOX_INVITATION_SIZE + FEED_PERMISSION_SIZE)
#define INBOX_VOUCHER_SIZE (2 + VOUCHER_SIZE)

typedef struct InboxMessage {
    InboxKind kind;
    FeedInvitation invitation; // INVITATION and REPLY only.
    union {
        Perm permission; // REPLY content, not the permission authorizing admission.
        Voucher voucher; // VOUCHER only; shares space with the mutually exclusive reply permission.
    };
} InboxMessage;

// Wire: kind:u16 big-endian, then its payload. No generic length or native struct padding.
// INVITATION carries the 255-byte invitation; REPLY adds the canonical 309-byte FEED permission.
// VOUCHER carries the canonical 285-byte voucher. Records can be concatenated.
// Codecs copy fields without allocation, signature verification, decryption, or inbox authorization.

// Caller supplies the selected kind's INBOX_*_SIZE output bytes.
// Return bytes written, or zero for an unsupported kind or a reply containing a non-FEED permission.
// Inputs must be valid and outside output; failure leaves output unchanged.
size_t marshal_inbox_message(uint8_t* out, const InboxMessage* message);

// Parse one record: positive result is bytes consumed; zero needs more input; -1 means invalid input.
// Stop the batch on unknown/invalid kind rather than guessing its length; do not remove that entry.
// Trailing records are untouched. Incomplete/invalid input leaves out unchanged; success copies all bytes.
// The caller buffers incomplete input for retry; parsing itself retains no pointers.
// At end of the batch, incomplete remaining bytes mean a truncated record.
int parse_inbox_message(InboxMessage* out, const uint8_t* bytes, size_t size);

#ifdef __cplusplus
}
#endif
