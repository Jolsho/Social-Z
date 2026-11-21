/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#pragma once

#include "blob/blob_put.h"
#include "feed/invitation.h"

// Validate a reply against its signed invitation and the current contact relationship.
// On success, copy the source feed ID from the invitation.
int feed_invitation_reply_source(
    struct Client* cli, const FeedInvitation* invitation, const Perm* permission,
    uint64_t now, HashT* source
);

// Accept Alice's returned invitation and Bob's FEED permission after loading the recipient range.
// Use fresh caller-supplied UTC seconds after the load; validation and queuing are synchronous.
// Verify both signatures, private routing, expiry, and the current source/contact relationship.
// CLIENT_DENIED means expiry or a removed/changed relationship; invalid crypto returns CLIENT_ERR.
// Shares recipient_permission_save's lifetime, serialization, callback, and duplicate contracts below.
// Also serialize contact relationship changes until completion. Expiry applies at queuing, not the ACK.
// Inputs are copied before return. No pending-invitation state or extra operation context is created.
int feed_invitation_accept(
    struct Client* cli, const FeedInvitation* invitation, const Perm* permission, uint64_t now,
    BlobPutCallback ready, void* context, ContextID* id
);

// Save an already validated FEED permission in the source feed's current recipient page.
// Caller must load the complete recipient range first, including confirming a missing [0, 0] page.
// Invitation signature/expiry, private routing, and current contact binding must be checked before saving.
// Copies input and stages the changed page; live records change only after STORED.
// Serialize feed collection, directory, and recipient-list edits until ready completes.
// The current variable-length page grows; page rollover remains separate work.
// CLIENT_OK queues one PUT and one callback. Failure/cancellation preserves the live records.
// An identical permission anywhere in the loaded list returns CLIENT_PARSE_DONE with id=0, no callback.
// Distinct permissions from the same peer are retained. Immediate errors queue no callback.
int recipient_permission_save(
    struct Client* cli, const HashT* feed_id, const Perm* permission,
    BlobPutCallback ready, void* context, ContextID* id
);
