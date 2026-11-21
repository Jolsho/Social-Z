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
// Loaded pages and messages stay newest first. The caller initiates fetches and eviction.
// ready runs once with DONE and a borrowed installed page, NOT_FOUND with NULL when no page remains,
// DENIED for node rejection, or ERR for malformed input, allocation/transport failure, or cancellation.
// page views may move after later loads/removal. Signature validation and message handling are separate work.
// Immediate errors queue no callback. Cancel via client_cancel_request; serialize inbox edits until ready.
int inbox_get_page(
    struct Client* cli, uint64_t before_block_id, uint32_t byte_limit,
    InboxPageCallback ready, void* context, ContextID* id
);

typedef uint64_t (*InboxClock)(void* context);
typedef void (*InboxReplyPassCallback)(struct Client* cli, const InboxPage* page, int result, void* context);

// Fetch one block and apply its valid replies in order. The clock supplies fresh UTC seconds.
// Serialize other edits to the feed directory, recipient lists, and contacts until completion.
// The callback borrows the fetched page, including when a reply load or save fails.
// Use another pass to retry. Previously saved permissions are deduplicated by the recipient list.
// Invalid replies are skipped. Invitations remain available for user acceptance.
// A queued pass calls ready once, including after inbox_cancel_reply_pass().
// Keep context alive through ready. Immediate errors queue no callback.
int inbox_get_page_with_replies(
    struct Client* cli, uint64_t before_block_id, uint32_t byte_limit,
    InboxClock clock, InboxReplyPassCallback ready, void* context
);
int inbox_cancel_reply_pass(struct Client* cli);

typedef void (*InboxSubmitCallback)(struct Client* cli, ContextID id, int result, void* context);

// Submit a prepared invitation, or pass a prepared FEED permission to submit its reply.
// Offer a reply after feed_permission_register acknowledges registration. Use fresh UTC seconds.
// The submission copies both inputs and attaches the current contact's received permission.
// CLIENT_OK starts the local request; the callback reports CLIENT_PARSE_DONE once the node queues it.
// Denial, a full outbox, and failure/cancellation report CLIENT_DENIED, CLIENT_OUTBOX_FULL, or CLIENT_ERR.
// Immediate errors queue no callback. Retrying uses the same invitation and optional FEED permission.
int inbox_submit(
    struct Client* cli, const FeedInvitation* invitation, const Perm* reply, uint64_t now,
    InboxSubmitCallback ready, void* context, ContextID* id
);

int inbox_send_request(struct Client* cli, ContextID id);
int inbox_page_handle_response(
    struct Client* cli, ContextID id, uint8_t* bytes, uint64_t size, uint64_t* consumed
);
CleanupResult inbox_page_cleanup(struct Client* cli, ContextID id);
int inbox_submit_handle_response(
    struct Client* cli, ContextID id, uint8_t* bytes, uint64_t size, uint64_t* consumed
);
CleanupResult inbox_submit_cleanup(struct Client* cli, ContextID id);
