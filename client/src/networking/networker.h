/*
 * Copyright (c) 2026 Jolsho
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#pragma once
#include "sz_client/client.h"
#include "memory/buffers.h"

// Report accepted bytes through consumed (0..size). Partial progress must pause delivery.
// Completion/error ends delivery; the host ignores any unconsumed remainder then.
typedef int (*ResponseParser)(
    struct Client* cli, ContextID id, uint8_t* bytes,
    uint64_t size, uint64_t* consumed
);

// Advance one outgoing step, independently of response parsing.
// Return CLIENT_OK; stop sending when the request body is complete.
// An error lets networking cancel and clean the context.
typedef int (*Sender)(struct Client* cli, ContextID id);
typedef enum CleanupResult {
    CLEANUP_DONE,
    CLEANUP_WAIT,
} CleanupResult;

typedef CleanupResult (*ParseStateCleanup)(struct Client* cli, ContextID id);

typedef struct HandlerEntry {
    ResponseParser parse_response;

    // Runs once on close. DONE means operation resources are released.
    // WAIT keeps context until the last callback calls networker_cleanup_done().
    ParseStateCleanup cleanup;

    Sender sender; // Optional; response-only operations leave this NULL.
} HandlerEntry;

// Only the current owner may modify or release the networking send buffer.
typedef enum BufferOwner {
    BUFFER_CLIENT = 0, // Zeroed contexts start with client ownership.
    BUFFER_TRANSPORT,
    BUFFER_FILESYSTEM,
} BufferOwner;

typedef enum ContextState {
    CON_DEAD,
    CON_IDLE,
    CON_SENDING,
    CON_RECEIVING,
    CON_CLOSING, // No delivery; operation cleanup or a host buffer return is still pending.
} ContextState;

typedef struct __attribute__((packed)) {
    ContextState state;
    uint8_t     handler_id;
    ContextID   next; // Free-list or sender-list link; a context belongs to at most one.
    BufferOwner send_owner;
    bool        response_paused; // Host retains any unconsumed response bytes.
    bool        request_started; // The host accepted begin; cancellation must abort its transport.

    // Operation state stays attached through CLOSING until cleanup reports completion.
    void*       context;

#ifndef PLATFORM_WASM
    int         fd;
#endif

} RequestContext;


#define MAX_CONNS 128

typedef struct {

    BufferPool* pool; // Borrowed; outlives networking and all retained send buffers.
    struct Client* client; // Owner supplied to operation handlers and host hooks.

    /* IDs */
    ContextID   free_head; // ;)
    ContextID   send_head, send_cursor;
    bool        polling; // Prevent host callbacks from polling recursively.

    /* Components */
    RequestContext    states[MAX_CONNS];
    uint32_t    since_used_last[MAX_CONNS];

    /* Buffers */
    Buffer*     recv_buffers;
    Buffer*     send_buffers;

    /* Handlers */
    const HandlerEntry* handlers;
    uint16_t    handlers_count;

} Networker;


// Initializes fresh state; destroy it before initializing it again.
// Set pool, client, and handlers before starting requests.
int init_networker(Networker* net);
void destroy_networker(Networker* net);
ContextID networker_new_context(Networker* net);
// Stop dispatch/sending and run registered cleanup once. Host-owned resources may delay release.
void networker_close_context(Networker* net, ContextID id);
// Call only after operation resources are released or handed to their caller.
// Also finishes a successful operation directly, without running cancellation cleanup.
void networker_cleanup_done(Networker* net, ContextID id);

int networker_parse_response(
    Networker* net, ContextID id, uint8_t* bytes,
    uint64_t size, uint64_t* consumed
);
// Set pause state before notifying the host; repeated calls are harmless.
void networker_pause_response(Networker* net, ContextID id);
void networker_resume_response(Networker* net, ContextID id);

void networker_return_buffer(Networker* net, Buffer* buffer);
int networker_cancel_request(Networker* net, ContextID id);
int networker_request_failed(Networker* net, ContextID id);

// Register once after installing the handler and its context state.
// Buffer waits stay on the list; each poll checks just one context.
void networker_start_sending(Networker* net, ContextID id);
// Remove when the body is complete, or before context cleanup/reuse.
// The list helpers set SENDING on registration and RECEIVING on removal.
void networker_stop_sending(Networker* net, ContextID id);

// Check one sender and advance the cursor, even when its buffer is held.
bool networker_poll(Networker* net);
