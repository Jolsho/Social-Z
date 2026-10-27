/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#pragma once

#include "blob/blob_put.h"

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
