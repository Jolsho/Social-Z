/*
 * Copyright (c) 2026 Jolsho
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#pragma once

#include "sz_client/client.h"
#include "sz_common/codec.h"

#ifdef __cplusplus
extern "C" {
#endif

// The host clears the entire client file store before starting each client session.
// No cached or temporary files survive startup, including deterministically labeled blobs.
// Complete asynchronous cleanup before client initialization; its cache index starts empty.
// The client owns cache membership and LRU eviction; the host never evicts on its own.

// Client-assigned session IDs; reserve each until its terminal completion.
// Storage sessions are independent of networking ContextIDs.
typedef uint32_t StorageID;

typedef enum StorageMode {
    STORAGE_READ,   // Open cached plaintext under its complete ciphertext hash.
    STORAGE_CREATE, // Create an unnamed temporary writer; name must be NULL.
} StorageMode;

typedef enum StorageResult {
    STORAGE_OK,
    STORAGE_NOT_FOUND,
    STORAGE_FULL,
    STORAGE_ERROR,
    // Core package-load outcome: the remote fetch is pending.
    // This lookup attempt is finished; no local I/O is outstanding.
    STORAGE_PENDING,
} StorageResult;

/* The host implements these hooks. Return CLIENT_OK when accepted, CLIENT_ERR otherwise.
 * An accepted call completes exactly once, later on the client thread, through callbacks below.
 * Rejected calls retain nothing and produce no callback. Only one call may be pending per ID.
 * Names are borrowed during submission; copy them if retained. Buffers follow separate rules.
 * Host completions use OK/NOT_FOUND/FULL/ERROR; PENDING is supplied only by the core package loader.
 */
int storage_open(
    struct Client* cli, StorageID id, StorageMode mode, const HashT* name
);

/* Read into the original client-owned buffer, starting at offset.
 * buffer->size requests a count within cap; completion replaces size with the actual count.
 * Success fills the requested count unless EOF is reached; size=0 means EOF.
 * Accepting retains the descriptor and allocation until client_storage_buffer_ready().
 * Do not resize or reuse either while pending. The host leaves b and cap unchanged.
 */
int storage_read(
    struct Client* cli, StorageID id, uint64_t offset, struct Buffer* buffer
);

// Append all buffer->size bytes to a temporary writer. Retention is the same as read.
// The host handles partial system writes; success means the entire supplied chunk was written.
// Leave buffer->size unchanged so the client can account for the appended bytes.
int storage_write(struct Client* cli, StorageID id, struct Buffer* buffer);

// Finish a temporary writer and make the same session readable; keep its ID reserved.
// Ciphertext is sealed for upload, then discarded through close. It is never cached.
int storage_seal(struct Client* cli, StorageID id);

// Publish verified plaintext under the complete ciphertext hash and close the session.
// Existing entries are immutable; reuse an existing entry without replacing it.
// Success makes the entry readable. Failure discards staging and preserves existing entries.
int storage_commit(struct Client* cli, StorageID id, const HashT* name);

// Release a cache reader, or discard a temporary object, including a sealed ciphertext file.
int storage_close(struct Client* cli, StorageID id);

// Remove cached plaintext using a fresh ID, without opening a session first.
// Already absent files count as successful deletion, allowing failed removals to be retried.
// The client owns cache membership and eviction policy; the host executes individual deletions.
// The host must not independently evict entries and rejects removal while readers hold them.
int storage_remove(struct Client* cli, StorageID id, const HashT* name);

/* The client core implements these completion entry points; the host calls them.
 * Worker threads must dispatch completions to the client thread through a synchronized handoff.
 * Cancellation waits for outstanding calls to return their buffers, then closes the session.
 * A submitted commit may still succeed after cancellation. Drain callbacks before client destruction.
 * Callbacks mark work ready; a later client_poll() advances it without recursive host calls.
 */

// Open or seal completed. size is the readable length on success (zero for a new writer).
// Failed open releases the ID. Failed seal leaves its temporary session for close to discard.
void client_storage_ready(
    struct Client* cli, StorageID id, StorageResult result, uint64_t size
);

// Return the original descriptor and allocation, even on failure; the session remains open.
// Only successful reads expose usable bytes. After I/O failure, close the session.
void client_storage_buffer_ready(
    struct Client* cli, StorageID id, struct Buffer* buffer, StorageResult result
);

// Commit, close, or remove completed. The ID is released on either success or failure.
// Closing releases host handles even if temporary-file removal reports an error.
void client_storage_finished(struct Client* cli, StorageID id, StorageResult result);

#ifdef __cplusplus
}
#endif
