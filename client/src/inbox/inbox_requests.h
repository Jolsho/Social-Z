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

typedef void (*InboxReadCallback)(
    struct Client* cli, ContextID id, int result, void* context
);

// Explicitly set a loaded message's read/unread flag through an owner-signed request.
// message is a borrowed, valid record from cli->inbox; keep inbox pages/records stable until ready.
// The local flag changes only after node OK. Failure/cancellation preserves it; neither refreshes expiry.
// Always submits, even if the local flag matches, because that cached value may be stale.
// Callback reports DONE, DENIED, or ERR, including cancellation. Immediate errors queue no callback.
// An expired/absent remote message is an idempotent OK; only this cached copy is updated locally.
// Retry by locating the message again and calling this function; views may move after a later page fetch.
int inbox_set_read(
    struct Client* cli, InboxRecord* message, InboxReadState read,
    InboxReadCallback ready, void* context, ContextID* id
);

int inbox_send_request(struct Client* cli, ContextID id);
int inbox_page_handle_response(
    struct Client* cli, ContextID id, uint8_t* bytes, uint64_t size, uint64_t* consumed
);
CleanupResult inbox_page_cleanup(struct Client* cli, ContextID id);
int inbox_read_state_handle_response(
    struct Client* cli, ContextID id, uint8_t* bytes, uint64_t size, uint64_t* consumed
);
CleanupResult inbox_read_state_cleanup(struct Client* cli, ContextID id);
