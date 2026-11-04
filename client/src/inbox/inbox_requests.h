/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#pragma once
#include "inbox/inbox.h"
#include "networking/networker.h"

typedef void (*InboxPageCallback)(
    struct Client* cli, ContextID id, const InboxPage* page, int result, void* context
);

// Fetch one block into cli->inbox: zero selects newest, otherwise newest ID strictly below before_block_id.
// Pass a byte limit for the complete encoded page, including its block header (e.g. 64 * 1024).
// Incoming records are copied directly into owned staging; only a complete page replaces live state.
// Loaded pages and messages stay newest first. Nothing is automatically fetched, marked read, or evicted.
// ready runs once with DONE and a borrowed installed page, NOT_FOUND with NULL when no page remains,
// DENIED for node rejection, or ERR for malformed input, allocation/transport failure, or cancellation.
// page views may move after later loads/removal. Signature validation and message handling are separate work.
// Immediate errors queue no callback. Cancel via client_cancel_request; serialize inbox edits until ready.
int inbox_get_page(
    struct Client* cli, uint64_t before_block_id, uint32_t byte_limit,
    InboxPageCallback ready, void* context, ContextID* id
);

int inbox_page_send(struct Client* cli, ContextID id);
int inbox_page_handle_response(
    struct Client* cli, ContextID id, uint8_t* bytes, uint64_t size, uint64_t* consumed
);
CleanupResult inbox_page_cleanup(struct Client* cli, ContextID id);
