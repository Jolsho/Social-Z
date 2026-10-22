/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#pragma once

#include "sz_client/storage.h"
#include "memory/buffers.h"
#include "filesystem/cache.h"

#define FS_SESSION_CAP 128

typedef enum FileCall {
    FILE_NONE,
    FILE_OPEN,
    FILE_READ,
    FILE_WRITE,
    FILE_SEAL,
    FILE_COMMIT,
    FILE_CLOSE,
    FILE_REMOVE,
} FileCall;

typedef enum FileState {
    FS_FREE,
    FS_IDLE,
    FS_WAITING,
    FS_READY,
    FS_FINISHED, // Terminal completion queued or being delivered; ID is still reserved.
} FileState;

// Invoked by polling, with the completed session still available for inspection.
// context belongs to the operation and must survive until its terminal callback.
typedef void (*FileReadyCallback)(struct Client* cli, StorageID id, void* context);

typedef struct FileSession {
    StorageID next; // Shared by free and ready lists; a session belongs to at most one.
    FileState state;
    FileCall call; // Pending while WAITING; identifies the completed call when ready.

    StorageMode mode;
    bool readable, canceled;

    StorageResult result;
    uint64_t size;
    Buffer* buffer; // Host-owned while read/write is pending; returned on completion.
    FileReadyCallback on_ready;
    void* context;

    HashT name; // Copied cache key; no entry pointers survive hash-table growth.
    bool cached;
} FileSession;

typedef struct FileSystem {
    struct Client* client;
    FileCache cache;
    FileSession sessions[FS_SESSION_CAP]; // ID zero is invalid.
    StorageID free_head, ready_head, ready_tail;
    size_t active_count, pending_count;
    bool polling;
} FileSystem;

int filesystem_init(FileSystem* fs, struct Client* cli, uint64_t budget);
// All sessions must be closed and all completions polled before destruction.
void filesystem_destroy(FileSystem* fs);

// READ pins an indexed file before host submission; known misses become polled NOT_FOUND.
// Return zero when no session is available. Host rejection becomes a polled error result.
StorageID filesystem_open(
    FileSystem* fs, StorageMode mode, const HashT* name,
    FileReadyCallback on_ready, void* context
);
// Zero also means the file is absent, pinned, or already being written/deleted.
StorageID filesystem_remove(
    FileSystem* fs, const HashT* name, FileReadyCallback on_ready, void* context
);
// Evict one least recently used, unpinned file. Zero means no candidate/session is available.
StorageID filesystem_evict(FileSystem* fs, FileReadyCallback on_ready, void* context);

// Owner calls these only on an idle session, after consuming its previous completion.
// Errors are delivered through on_ready, including immediate host rejection.
// Rejected close/commit submissions leave the session open for cleanup or retry.
void filesystem_read(FileSystem* fs, StorageID id, uint64_t offset, Buffer* buffer);
void filesystem_write(FileSystem* fs, StorageID id, Buffer* buffer);
void filesystem_seal(FileSystem* fs, StorageID id);
// Admission failures (budget full or hash unavailable) leave staging open for eviction/retry.
void filesystem_commit(FileSystem* fs, StorageID id, const HashT* name);
void filesystem_close(FileSystem* fs, StorageID id);

// Wait for pending I/O, then close; suppress intermediate operation callbacks.
// A rejected close is reported for retry; otherwise on_ready runs at terminal completion.
void filesystem_cancel(FileSystem* fs, StorageID id);

// Client-thread completion routing; host worker threads must marshal callbacks to this thread.
void filesystem_ready(FileSystem* fs, StorageID id, StorageResult result, uint64_t size);
void filesystem_buffer_ready(FileSystem* fs, StorageID id, Buffer* buffer, StorageResult result);
void filesystem_finished(FileSystem* fs, StorageID id, StorageResult result);

// Deliver one ready completion. True means queued completions or host calls remain.
bool filesystem_poll(FileSystem* fs);

static inline bool filesystem_has_work(const FileSystem* fs) {
    return fs->ready_head || fs->pending_count;
}
