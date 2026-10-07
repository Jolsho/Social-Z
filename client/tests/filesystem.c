/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "client.h"
#include <assert.h>
#include <string.h>

static FileCall reject;
static size_t closes;
static size_t opens;
static Buffer* retained;
static uint64_t read_offset;

typedef struct Operation {
    size_t callbacks;
    FileCall completed;
    StorageResult result;
    Buffer* buffer;
    uint64_t size;
    bool canceled;
} Operation;

static void resumed(struct Client* cli, StorageID id, void* context) {
    Operation* operation = context;
    FileSession* session = &cli->fs.sessions[id];
    assert(session->state == FS_IDLE || session->state == FS_FINISHED);
    operation->callbacks++;
    operation->completed = session->call;
    operation->result = session->result;
    operation->buffer = session->buffer;
    operation->size = session->size;
    operation->canceled = session->canceled;
}

int storage_open(struct Client* cli, StorageID id, StorageMode mode, const HashT* name) {
    assert(cli->fs.sessions[id].call == FILE_OPEN);
    assert((mode == STORAGE_CREATE) == (name == NULL));
    opens++;
    return reject == FILE_OPEN ? CLIENT_ERR : CLIENT_OK;
}

int storage_read(struct Client* cli, StorageID id, uint64_t offset, Buffer* buffer) {
    assert(cli->fs.sessions[id].call == FILE_READ && !retained);
    read_offset = offset;
    if (reject == FILE_READ) {
        return CLIENT_ERR;
    }
    retained = buffer;
    return CLIENT_OK;
}

int storage_write(struct Client* cli, StorageID id, Buffer* buffer) {
    assert(cli->fs.sessions[id].call == FILE_WRITE && !retained);
    if (reject == FILE_WRITE) {
        return CLIENT_ERR;
    }
    retained = buffer;
    return CLIENT_OK;
}

int storage_seal(struct Client* cli, StorageID id) {
    assert(cli->fs.sessions[id].call == FILE_SEAL);
    return reject == FILE_SEAL ? CLIENT_ERR : CLIENT_OK;
}

int storage_commit(struct Client* cli, StorageID id, const HashT* name) {
    assert(cli->fs.sessions[id].call == FILE_COMMIT && name);
    return reject == FILE_COMMIT ? CLIENT_ERR : CLIENT_OK;
}

int storage_close(struct Client* cli, StorageID id) {
    assert(cli->fs.sessions[id].call == FILE_CLOSE && !retained);
    closes++;
    return reject == FILE_CLOSE ? CLIENT_ERR : CLIENT_OK;
}

int storage_remove(struct Client* cli, StorageID id, const HashT* name) {
    assert(cli->fs.sessions[id].call == FILE_REMOVE && name);
    return reject == FILE_REMOVE ? CLIENT_ERR : CLIENT_OK;
}

static struct Client* setup(void) {
    reject = FILE_NONE;
    retained = NULL;
    closes = 0;
    opens = 0;
    struct Client* cli = init_client(1024);
    assert(cli);
    assert(cli->fs.cache.budget == 1024);
    assert(cli->fs.cache.entries.size == 0 && cli->fs.cache.bytes == 0);
    return cli;
}

static void return_buffer(struct Client* cli, StorageID id, StorageResult result) {
    Buffer* buffer = retained;
    retained = NULL;
    client_storage_buffer_ready(cli, id, buffer, result);
}

static StorageID create_file(struct Client* cli, Operation* operation, uint64_t size) {
    StorageID id = filesystem_open(&cli->fs, STORAGE_CREATE, NULL, resumed, operation);
    assert(id);
    client_storage_ready(cli, id, STORAGE_OK, 0);
    client_poll(cli);

    uint8_t bytes[32] = {0};
    assert(size <= sizeof(bytes));
    Buffer buffer = {.b = bytes, .cap = sizeof(bytes), .size = size};
    filesystem_write(&cli->fs, id, &buffer);
    return_buffer(cli, id, STORAGE_OK);
    client_poll(cli);
    return id;
}

static void publish_file(struct Client* cli, const HashT* hash, uint64_t size) {
    Operation operation = {0};
    StorageID id = create_file(cli, &operation, size);
    filesystem_commit(&cli->fs, id, hash);
    assert(!file_cache_contains(&cli->fs.cache, hash));
    client_storage_finished(cli, id, STORAGE_OK);
    client_poll(cli);
    assert(file_cache_contains(&cli->fs.cache, hash));
}

static void temporary_flow(void) {
    struct Client* cli = setup();
    Operation operation = {0};
    StorageID id = filesystem_open(&cli->fs, STORAGE_CREATE, NULL, resumed, &operation);
    assert(id && client_poll(cli) && !operation.callbacks);
    client_storage_ready(cli, id, STORAGE_OK, 0);
    client_storage_ready(cli, id, STORAGE_OK, 0); // Duplicate completions cannot requeue the slot.
    assert(cli->fs.sessions[id].state == FS_READY && cli->fs.pending_count == 0);
    assert(!operation.callbacks); // Completion only queues; it does not execute the operation.
    assert(!client_poll(cli) && operation.completed == FILE_OPEN);

    uint8_t bytes[] = {1, 2, 3};
    Buffer buffer = {.b = bytes, .cap = sizeof(bytes), .size = sizeof(bytes)};
    filesystem_write(&cli->fs, id, &buffer);
    assert(retained == &buffer && client_poll(cli) && operation.callbacks == 1);
    Buffer wrong = buffer;
    client_storage_buffer_ready(cli, id, &wrong, STORAGE_OK);
    assert(cli->fs.sessions[id].call == FILE_WRITE);
    return_buffer(cli, id, STORAGE_OK);
    client_storage_buffer_ready(cli, id, &buffer, STORAGE_OK);
    assert(cli->fs.sessions[id].state == FS_READY && cli->fs.pending_count == 0);
    assert(!client_poll(cli) && operation.buffer == &buffer);

    filesystem_seal(&cli->fs, id);
    client_storage_ready(cli, id, STORAGE_OK, sizeof(bytes));
    assert(!client_poll(cli) && operation.size == sizeof(bytes));
    assert(cli->fs.sessions[id].readable);

    filesystem_read(&cli->fs, id, 2, &buffer);
    assert(read_offset == 2 && retained == &buffer);
    bytes[0] = 3; // Stand in for a host read reaching EOF after one byte.
    buffer.size = 1;
    return_buffer(cli, id, STORAGE_OK);
    assert(!client_poll(cli) && operation.completed == FILE_READ && operation.buffer->size == 1);

    filesystem_close(&cli->fs, id);
    client_storage_finished(cli, id, STORAGE_OK);
    client_storage_finished(cli, id, STORAGE_OK);
    // Terminal IDs remain reserved until their callback runs.
    assert(cli->fs.sessions[id].state == FS_FINISHED && cli->fs.pending_count == 0);
    assert(!client_poll(cli) && operation.completed == FILE_CLOSE);
    assert(cli->fs.sessions[id].state == FS_FREE && !cli->fs.active_count);
    destroy_client(cli);
}

static void cached_and_published_files(void) {
    struct Client* cli = setup();
    Operation read = {0}, write = {0};
    HashT hash = {{7}};
    StorageID reader = filesystem_open(&cli->fs, STORAGE_READ, &hash, resumed, &read);
    assert(opens == 0); // An authoritative miss never submits a host open.
    StorageID writer = filesystem_open(&cli->fs, STORAGE_CREATE, NULL, resumed, &write);
    client_storage_ready(cli, reader, STORAGE_NOT_FOUND, 0);
    client_storage_ready(cli, writer, STORAGE_OK, 0);
    assert(client_poll(cli) && read.result == STORAGE_NOT_FOUND && !write.callbacks);
    assert(cli->fs.sessions[reader].state == FS_FREE);
    assert(!client_poll(cli) && write.callbacks == 1);

    filesystem_commit(&cli->fs, writer, &hash);
    client_storage_finished(cli, writer, STORAGE_FULL);
    assert(!client_poll(cli) && write.result == STORAGE_FULL);
    assert(!cli->fs.active_count);

    publish_file(cli, &hash, 20);
    reader = filesystem_open(&cli->fs, STORAGE_READ, &hash, resumed, &read);
    client_storage_ready(cli, reader, STORAGE_OK, 20);
    assert(!client_poll(cli) && read.size == 20 && cli->fs.sessions[reader].readable);
    uint8_t bytes[3];
    Buffer buffer = {.b = bytes, .cap = sizeof(bytes), .size = sizeof(bytes)};
    filesystem_read(&cli->fs, reader, 20, &buffer);
    buffer.size = 0; // A successful read at EOF returns ownership with zero bytes.
    return_buffer(cli, reader, STORAGE_OK);
    assert(!client_poll(cli) && read.buffer->size == 0);
    filesystem_close(&cli->fs, reader);
    client_storage_finished(cli, reader, STORAGE_OK);
    assert(!client_poll(cli));

    StorageID remover = filesystem_remove(&cli->fs, &hash, resumed, &read);
    client_storage_finished(cli, remover, STORAGE_OK);
    assert(!client_poll(cli) && read.completed == FILE_REMOVE);
    assert(!file_cache_contains(&cli->fs.cache, &hash) && cli->fs.cache.bytes == 0);
    destroy_client(cli);
}

static void lru_and_budget(void) {
    struct Client* cli = setup();
    cli->fs.cache.budget = 30;
    HashT first = {{1}}, second = {{2}}, third = {{3}}, victim;
    publish_file(cli, &first, 10);
    publish_file(cli, &second, 20);
    assert(file_cache_lru(&cli->fs.cache, &victim));
    assert(memcmp(&victim, &first, sizeof(victim)) == 0);

    Operation operation = {0};
    StorageID reader = filesystem_open(&cli->fs, STORAGE_READ, &first, resumed, &operation);
    assert(!filesystem_remove(&cli->fs, &first, resumed, &operation));
    assert(file_cache_lru(&cli->fs.cache, &victim));
    assert(memcmp(&victim, &second, sizeof(victim)) == 0);
    client_storage_ready(cli, reader, STORAGE_OK, 10);
    client_poll(cli);
    filesystem_close(&cli->fs, reader);
    client_storage_finished(cli, reader, STORAGE_OK);
    client_poll(cli);
    assert(file_cache_lru(&cli->fs.cache, &victim));
    assert(memcmp(&victim, &second, sizeof(victim)) == 0); // First was used more recently.

    StorageID writer = create_file(cli, &operation, 5);
    filesystem_commit(&cli->fs, writer, &third);
    assert(!client_poll(cli) && operation.result == STORAGE_FULL);
    assert(cli->fs.sessions[writer].state == FS_IDLE && cli->fs.cache.bytes == 30);

    StorageID remover = filesystem_evict(&cli->fs, resumed, &operation);
    assert(remover && !file_cache_contains(&cli->fs.cache, &second));
    assert(cli->fs.cache.bytes == 30); // Pending deletion has not freed its budget.
    filesystem_commit(&cli->fs, writer, &second);
    client_poll(cli);
    assert(operation.result == STORAGE_ERROR); // No replacement while deletion is pending.
    client_storage_finished(cli, remover, STORAGE_ERROR);
    client_poll(cli);
    assert(cli->fs.cache.bytes == 30 && !file_cache_contains(&cli->fs.cache, &second));

    remover = filesystem_remove(&cli->fs, &second, resumed, &operation);
    assert(remover); // Failed deletions can be retried by hash.
    client_storage_finished(cli, remover, STORAGE_OK);
    client_poll(cli);
    assert(cli->fs.cache.bytes == 10);

    filesystem_commit(&cli->fs, writer, &third);
    assert(!file_cache_contains(&cli->fs.cache, &third) && cli->fs.cache.bytes == 15);
    client_storage_finished(cli, writer, STORAGE_OK);
    client_poll(cli);
    assert(file_cache_contains(&cli->fs.cache, &third));
    destroy_client(cli);
}

static void missing_and_duplicate_files(void) {
    struct Client* cli = setup();
    HashT hash = {{9}};
    publish_file(cli, &hash, 10);
    Operation operation = {0};

    StorageID reader = filesystem_open(&cli->fs, STORAGE_READ, &hash, resumed, &operation);
    client_storage_ready(cli, reader, STORAGE_NOT_FOUND, 0);
    client_poll(cli);
    assert(operation.result == STORAGE_NOT_FOUND);
    assert(!file_cache_contains(&cli->fs.cache, &hash) && cli->fs.cache.bytes == 0);

    publish_file(cli, &hash, 10);
    StorageID writer = create_file(cli, &operation, 10);
    filesystem_commit(&cli->fs, writer, &hash);
    assert(cli->fs.cache.bytes == 10); // Duplicate publication does not charge twice.
    assert(!filesystem_evict(&cli->fs, resumed, &operation));
    client_storage_finished(cli, writer, STORAGE_OK);
    client_poll(cli);
    assert(file_cache_contains(&cli->fs.cache, &hash) && cli->fs.cache.bytes == 10);

    reject = FILE_REMOVE;
    StorageID remover = filesystem_evict(&cli->fs, resumed, &operation);
    assert(remover);
    client_poll(cli);
    assert(!file_cache_contains(&cli->fs.cache, &hash) && cli->fs.cache.bytes == 10);
    reject = FILE_NONE;
    remover = filesystem_remove(&cli->fs, &hash, resumed, &operation);
    client_storage_finished(cli, remover, STORAGE_OK);
    client_poll(cli);
    assert(cli->fs.cache.bytes == 0);
    destroy_client(cli);
}

static void index_growth_and_missing_readers(void) {
    struct Client* cli = setup();
    HashT first = {{1}}, hash = {{0}};
    publish_file(cli, &first, 1);
    Operation operation = {0};
    StorageID reader = filesystem_open(&cli->fs, STORAGE_READ, &first, resumed, &operation);

    // Grow the hash table while a session is pinned; sessions retain keys, not entry pointers.
    for (uint32_t n = 2; n <= 130; n++) {
        memcpy(hash.b, &n, sizeof(n));
        publish_file(cli, &hash, 1);
    }
    assert(cli->fs.cache.entries.size == 130 && cli->fs.cache.bytes == 130);
    StorageID other = filesystem_open(&cli->fs, STORAGE_READ, &first, resumed, &operation);
    client_storage_ready(cli, reader, STORAGE_NOT_FOUND, 0);
    client_poll(cli);
    assert(!file_cache_contains(&cli->fs.cache, &first) && cli->fs.cache.bytes == 130);

    // Remaining pins keep metadata alive until the last failed reader releases it.
    client_storage_ready(cli, other, STORAGE_NOT_FOUND, 0);
    client_poll(cli);
    assert(cli->fs.cache.entries.size == 129 && cli->fs.cache.bytes == 129);
    destroy_client(cli);
}

static void cancellation(void) {
    for (int pending_io = 0; pending_io < 2; pending_io++) {
        struct Client* cli = setup();
        Operation operation = {0};
        StorageID id = filesystem_open(&cli->fs, STORAGE_CREATE, NULL, resumed, &operation);
        if (pending_io) {
            client_storage_ready(cli, id, STORAGE_OK, 0);
            client_poll(cli);
            uint8_t bytes[3] = {0};
            Buffer buffer = {.b = bytes, .cap = sizeof(bytes), .size = sizeof(bytes)};
            filesystem_write(&cli->fs, id, &buffer);
            filesystem_cancel(&cli->fs, id);
            assert(!closes && retained == &buffer);
            return_buffer(cli, id, STORAGE_ERROR);
        } else {
            filesystem_cancel(&cli->fs, id);
            client_storage_ready(cli, id, STORAGE_OK, 0);
        }
        size_t before = operation.callbacks;
        assert(client_poll(cli) && closes == 1 && operation.callbacks == before);
        client_storage_finished(cli, id, STORAGE_OK);
        assert(!client_poll(cli) && operation.canceled);
        assert(operation.callbacks == before + 1 && !cli->fs.active_count);
        destroy_client(cli);
    }
}

static void rejection_and_exhaustion(void) {
    struct Client* cli = setup();
    Operation operation = {0};
    reject = FILE_OPEN;
    for (size_t i = 1; i < FS_SESSION_CAP; i++) {
        assert(filesystem_open(&cli->fs, STORAGE_CREATE, NULL, resumed, &operation));
    }
    assert(!filesystem_open(&cli->fs, STORAGE_CREATE, NULL, resumed, &operation));
    assert(!operation.callbacks);
    while (client_poll(cli)) {
    }
    assert(operation.callbacks == FS_SESSION_CAP - 1 && !cli->fs.active_count);

    reject = FILE_NONE;
    StorageID id = filesystem_open(&cli->fs, STORAGE_CREATE, NULL, resumed, &operation);
    client_storage_ready(cli, id, STORAGE_OK, 0);
    client_poll(cli);
    uint8_t bytes[3] = {0};
    Buffer buffer = {.b = bytes, .cap = sizeof(bytes), .size = sizeof(bytes)};
    reject = FILE_WRITE;
    filesystem_write(&cli->fs, id, &buffer);
    assert(!retained && !client_poll(cli) && operation.result == STORAGE_ERROR);
    assert(operation.buffer == &buffer && cli->fs.sessions[id].state != FS_FREE);

    HashT hash = {{5}};
    reject = FILE_COMMIT;
    filesystem_commit(&cli->fs, id, &hash);
    assert(!client_poll(cli) && operation.completed == FILE_COMMIT);
    assert(cli->fs.sessions[id].state != FS_FREE); // Rejected submission retains the temporary session.

    reject = FILE_CLOSE;
    filesystem_close(&cli->fs, id);
    assert(!client_poll(cli) && operation.result == STORAGE_ERROR);
    assert(cli->fs.sessions[id].state != FS_FREE); // Rejection did not close the host's existing handle.
    reject = FILE_NONE;
    filesystem_close(&cli->fs, id);
    client_storage_finished(cli, id, STORAGE_OK);
    assert(!client_poll(cli) && !cli->fs.active_count);
    destroy_client(cli);
}

int main(void) {
    temporary_flow();
    cached_and_published_files();
    lru_and_budget();
    missing_and_duplicate_files();
    index_growth_and_missing_readers();
    cancellation();
    rejection_and_exhaustion();
    return 0;
}

// These tests exercise storage independently of network transport.
int request_begin(struct Client* cli, ContextID id) {
    (void)cli;
    (void)id;
    return CLIENT_ERR;
}
int request_write(struct Client* cli, ContextID id, Buffer* buffer) {
    (void)cli;
    (void)id;
    (void)buffer;
    return CLIENT_ERR;
}
int request_end(struct Client* cli, ContextID id) {
    (void)cli;
    (void)id;
    return CLIENT_ERR;
}
void request_abort(struct Client* cli, ContextID id) {
    (void)cli;
    (void)id;
}
