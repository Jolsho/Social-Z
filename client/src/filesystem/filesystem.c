/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "filesystem/filesystem.h"
#include <assert.h>
#include <string.h>

int filesystem_init(FileSystem* fs, struct Client* cli, uint64_t budget) {
    memset(fs, 0, sizeof(*fs));
    fs->client = cli;

    for (StorageID id = 1; id < FS_SESSION_CAP - 1; id++) {
        fs->sessions[id].next = id + 1;
    }
    fs->free_head = 1;

    // The host has already wiped storage, so this empty index is authoritative.
    return file_cache_init(&fs->cache, budget);
}

void filesystem_destroy(FileSystem* fs) {
    assert(!fs->active_count); // Open files and host-held buffers must be drained first.
    file_cache_destroy(&fs->cache);
    memset(fs, 0, sizeof(*fs));
}

static StorageID reserve_file_session(FileSystem* fs, FileReadyCallback on_ready, void* context) {
    assert(on_ready);
    StorageID id = fs->free_head;
    if (!id) {
        return 0;
    }

    FileSession* session = &fs->sessions[id];
    fs->free_head = session->next;
    *session = (FileSession){
        .state = FS_IDLE, .on_ready = on_ready, .context = context,
    };
    fs->active_count++;
    return id;
}

// All completions, including immediate rejection, go through the same ready queue.
static void queue_file_completion(
    FileSystem* fs, StorageID id, StorageResult result, bool rejected
) {
    FileSession* session = &fs->sessions[id];
    session->result = result;
    bool terminal =
        (!rejected && (session->call == FILE_CLOSE || session->call == FILE_COMMIT)) ||
        session->call == FILE_REMOVE ||
        (session->call == FILE_OPEN && result != STORAGE_OK);

    // Update membership before the owner observes completion. Failed deletions remain charged.
    if (session->cached) {
        if (session->call == FILE_COMMIT) {
            file_cache_complete_commit(&fs->cache, &session->name, result == STORAGE_OK);
            session->cached = false;
        } else if (session->call == FILE_REMOVE) {
            file_cache_complete_remove(&fs->cache, &session->name, result == STORAGE_OK);
            session->cached = false;
        } else if (terminal) {
            bool missing = session->call == FILE_OPEN && result == STORAGE_NOT_FOUND;
            file_cache_release(&fs->cache, &session->name, missing);
            session->cached = false;
        }
    }
    if (session->call == FILE_WRITE && result == STORAGE_OK) {
        session->size += session->buffer->size;
    }

    fs->pending_count--;

    session->state = terminal ? FS_FINISHED : FS_READY;
    session->next = 0;
    if (fs->ready_tail) {
        fs->sessions[fs->ready_tail].next = id;
    } else {
        fs->ready_head = id;
    }
    fs->ready_tail = id;
}

// Local misses/admission failures use the same deferred callback as host completions.
static void reject_file_call(FileSystem* fs, StorageID id, FileCall call, StorageResult result) {
    FileSession* session = &fs->sessions[id];
    assert(session->state == FS_IDLE);
    session->state = FS_WAITING;
    session->call = call;
    session->buffer = NULL;
    fs->pending_count++;
    queue_file_completion(fs, id, result, true);
}

static void submit_file_call(
    FileSystem* fs, StorageID id, FileCall call,
    const HashT* name, uint64_t offset, Buffer* buffer
) {
    FileSession* session = &fs->sessions[id];
    assert(session->state == FS_IDLE);
    session->state = FS_WAITING;
    session->call = call;
    session->buffer = buffer;
    fs->pending_count++;

    int result = CLIENT_ERR;
    switch (call) {
        case FILE_OPEN:
            result = storage_open(fs->client, id, session->mode, name);
            break;
        case FILE_READ:
            result = storage_read(fs->client, id, offset, buffer);
            break;
        case FILE_WRITE:
            result = storage_write(fs->client, id, buffer);
            break;
        case FILE_SEAL:
            result = storage_seal(fs->client, id);
            break;
        case FILE_COMMIT:
            result = storage_commit(fs->client, id, name);
            break;
        case FILE_CLOSE:
            result = storage_close(fs->client, id);
            break;
        case FILE_REMOVE:
            result = storage_remove(fs->client, id, name);
            break;
        case FILE_NONE:
            break;
    }
    if (result != CLIENT_OK) {
        queue_file_completion(fs, id, STORAGE_ERROR, true);
    }
}

StorageID filesystem_open(
    FileSystem* fs, StorageMode mode, const HashT* name,
    FileReadyCallback on_ready, void* context
) {
    StorageID id = reserve_file_session(fs, on_ready, context);
    if (id) {
        FileSession* session = &fs->sessions[id];
        session->mode = mode;
        if (mode == STORAGE_READ) {
            if (!file_cache_pin(&fs->cache, name)) {
                reject_file_call(fs, id, FILE_OPEN, STORAGE_NOT_FOUND);
                return id;
            }
            session->name = *name;
            session->cached = true;
        }
        submit_file_call(fs, id, FILE_OPEN, name, 0, NULL);
    }
    return id;
}

StorageID filesystem_remove(
    FileSystem* fs, const HashT* name, FileReadyCallback on_ready, void* context
) {
    if (!fs->free_head || !file_cache_begin_remove(&fs->cache, name)) {
        return 0;
    }

    StorageID id = reserve_file_session(fs, on_ready, context);
    fs->sessions[id].name = *name;
    fs->sessions[id].cached = true;
    submit_file_call(fs, id, FILE_REMOVE, name, 0, NULL);
    return id;
}

StorageID filesystem_evict(FileSystem* fs, FileReadyCallback on_ready, void* context) {
    HashT name;
    if (!file_cache_lru(&fs->cache, &name)) {
        return 0;
    }
    return filesystem_remove(fs, &name, on_ready, context);
}

void filesystem_read(FileSystem* fs, StorageID id, uint64_t offset, Buffer* buffer) {
    assert(fs->sessions[id].readable && buffer->size <= buffer->cap);
    submit_file_call(fs, id, FILE_READ, NULL, offset, buffer);
}

void filesystem_write(FileSystem* fs, StorageID id, Buffer* buffer) {
    assert(fs->sessions[id].mode == STORAGE_CREATE && !fs->sessions[id].readable);
    assert(buffer->size <= buffer->cap);
    submit_file_call(fs, id, FILE_WRITE, NULL, 0, buffer);
}

void filesystem_seal(FileSystem* fs, StorageID id) {
    assert(fs->sessions[id].mode == STORAGE_CREATE && !fs->sessions[id].readable);
    submit_file_call(fs, id, FILE_SEAL, NULL, 0, NULL);
}

void filesystem_commit(FileSystem* fs, StorageID id, const HashT* name) {
    FileSession* session = &fs->sessions[id];
    assert(session->state == FS_IDLE && session->mode == STORAGE_CREATE);
    StorageResult result = file_cache_reserve_commit(&fs->cache, name, session->size);
    if (result != STORAGE_OK) {
        reject_file_call(fs, id, FILE_COMMIT, result);
        return;
    }

    session->name = *name;
    session->cached = true;
    submit_file_call(fs, id, FILE_COMMIT, name, 0, NULL);
}

void filesystem_close(FileSystem* fs, StorageID id) {
    submit_file_call(fs, id, FILE_CLOSE, NULL, 0, NULL);
}

void filesystem_cancel(FileSystem* fs, StorageID id) {
    FileSession* session = &fs->sessions[id];
    session->canceled = true;
    if (session->state == FS_IDLE) {
        filesystem_close(fs, id);
    }
}

void filesystem_ready(FileSystem* fs, StorageID id, StorageResult result, uint64_t size) {
    if (!id || id >= FS_SESSION_CAP) {
        return;
    }
    FileSession* session = &fs->sessions[id];
    if (session->state != FS_WAITING ||
        (session->call != FILE_OPEN && session->call != FILE_SEAL)) {
        return;
    }
    if (result == STORAGE_OK) {
        session->size = size;
        session->readable = session->call == FILE_SEAL || session->mode == STORAGE_READ;
    }
    queue_file_completion(fs, id, result, false);
}

void filesystem_buffer_ready(FileSystem* fs, StorageID id, Buffer* buffer, StorageResult result) {
    if (!id || id >= FS_SESSION_CAP) {
        return;
    }
    FileSession* session = &fs->sessions[id];
    if (session->state != FS_WAITING ||
        (session->call != FILE_READ && session->call != FILE_WRITE) ||
        session->buffer != buffer) {
        return;
    }
    queue_file_completion(fs, id, result, false);
}

void filesystem_finished(FileSystem* fs, StorageID id, StorageResult result) {
    if (!id || id >= FS_SESSION_CAP) {
        return;
    }
    FileSession* session = &fs->sessions[id];
    FileCall call = session->call;
    if (session->state != FS_WAITING ||
        (call != FILE_CLOSE && call != FILE_COMMIT && call != FILE_REMOVE)) {
        return;
    }
    queue_file_completion(fs, id, result, false);
}

bool filesystem_poll(FileSystem* fs) {
    if (fs->polling || !fs->ready_head) {
        return filesystem_has_work(fs);
    }

    StorageID id = fs->ready_head;
    FileSession* session = &fs->sessions[id];
    fs->ready_head = session->next;
    if (!fs->ready_head) {
        fs->ready_tail = 0;
    }
    bool terminal = session->state == FS_FINISHED;
    if (!terminal) {
        session->state = FS_IDLE;
    }
    session->next = 0;
    fs->polling = true;

    if (session->canceled && !terminal && session->call != FILE_CLOSE) {
        // Completion returned the buffer. Close before allowing operation cleanup to run.
        filesystem_close(fs, id);
    } else {
        session->on_ready(fs->client, id, session->context);
        if (terminal) {
            memset(session, 0, sizeof(*session));
            session->next = fs->free_head;
            fs->free_head = id;
            fs->active_count--;
        }
    }

    fs->polling = false;
    return filesystem_has_work(fs);
}
