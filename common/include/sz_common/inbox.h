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
    INBOX_VOUCHER = 3, // Reserved until the canonical voucher payload is defined.
} InboxKind;

#define INBOX_INVITATION_SIZE (2 + FEED_INVITATION_SIZE)
#define INBOX_REPLY_SIZE (INBOX_INVITATION_SIZE + FEED_PERMISSION_SIZE)

typedef struct InboxMessage {
    InboxKind kind;
    FeedInvitation invitation;
    Perm permission; // FEED_REPLY only; the permission being delivered, not admission wrapping.
} InboxMessage;

// Wire: kind:u16 big-endian, then its payload. No generic length or native struct padding.
// INVITATION carries the 255-byte invitation; REPLY adds the canonical 277-byte FEED permission.
// Records can be concatenated. VOUCHER is reserved, and currently rejected along with unknown kinds.
// Codecs copy fields without allocation, signature verification, decryption, or inbox authorization.

// Caller supplies INBOX_INVITATION_SIZE or INBOX_REPLY_SIZE output bytes for the selected kind.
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
