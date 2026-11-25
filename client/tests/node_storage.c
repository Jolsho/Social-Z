/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#define _POSIX_C_SOURCE 200809L

#include "node_login.h"
#include "filesystem/filesystem.h"
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <sodium.h>
#include <sys/stat.h>
#include <unistd.h>

typedef struct StorageRequest {
    FileCall call;
    StorageID id;
    StorageMode mode;
    HashT name;
    uint64_t offset;
    Buffer* buffer;
} StorageRequest;

// The integration fixture runs one file operation at a time on the client thread.
static StorageRequest pending;
static const char staging_name[] = "incoming";
static int directory_fd = -1, file_fd = -1;
static StorageID file_id;
static bool writing;

void test_storage_use_directory(int directory) {
    assert(!pending.call && file_fd < 0);
    directory_fd = directory;
}

static int queue_file(StorageRequest request) {
    if (directory_fd < 0) {
        return CLIENT_ERR;
    }
    assert(!pending.call);
    assert(request.call == FILE_OPEN ? file_fd < 0 : file_fd >= 0 && request.id == file_id);
    pending = request;
    return CLIENT_OK;
}

int storage_open(struct Client* cli, StorageID id, StorageMode mode, const HashT* name) {
    (void)cli;
    StorageRequest request = {.call = FILE_OPEN, .id = id, .mode = mode};
    if (name) {
        request.name = *name;
    }
    return queue_file(request);
}

int storage_read(struct Client* cli, StorageID id, uint64_t offset, Buffer* buffer) {
    (void)cli;
    return queue_file((StorageRequest){.call = FILE_READ, .id = id, .offset = offset, .buffer = buffer});
}

int storage_write(struct Client* cli, StorageID id, Buffer* buffer) {
    (void)cli;
    return queue_file((StorageRequest){.call = FILE_WRITE, .id = id, .buffer = buffer});
}

int storage_commit(struct Client* cli, StorageID id, const HashT* name) {
    (void)cli;
    return queue_file((StorageRequest){.call = FILE_COMMIT, .id = id, .name = *name});
}

int storage_close(struct Client* cli, StorageID id) {
    (void)cli;
    return queue_file((StorageRequest){.call = FILE_CLOSE, .id = id});
}

int storage_seal(struct Client* cli, StorageID id) {
    (void)cli;
    (void)id;
    return CLIENT_ERR;
}

int storage_remove(struct Client* cli, StorageID id, const HashT* name) {
    (void)cli;
    (void)id;
    (void)name;
    return CLIENT_ERR;
}

void test_storage_poll(struct Client* cli) {
    StorageRequest request = pending;
    pending = (StorageRequest){0};
    if (!request.call) {
        return;
    }

    StorageResult result = STORAGE_OK;
    char name[2 * HASH_SIZE + 1];
    switch (request.call) {
        case FILE_OPEN: {
            writing = request.mode == STORAGE_CREATE;
            if (writing) {
                file_fd = openat(directory_fd, staging_name, O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC, 0600);
            } else {
                sodium_bin2hex(name, sizeof(name), request.name.b, HASH_SIZE);
                file_fd = openat(directory_fd, name, O_RDONLY | O_CLOEXEC);
            }

            uint64_t size = 0;
            if (file_fd < 0) {
                result = !writing && errno == ENOENT ? STORAGE_NOT_FOUND : STORAGE_ERROR;
            } else if (!writing) {
                struct stat stat;
                if (fstat(file_fd, &stat) != 0) {
                    close(file_fd);
                    file_fd = -1;
                    result = STORAGE_ERROR;
                } else {
                    size = (uint64_t)stat.st_size;
                }
            }
            file_id = file_fd >= 0 ? request.id : 0;
            client_storage_ready(cli, request.id, result, size);
            return;
        }

        case FILE_READ: {
            Buffer* buffer = request.buffer;
            ssize_t read_size = pread(file_fd, buffer->b, buffer->size, (off_t)request.offset);
            if (read_size >= 0) {
                buffer->size = (uint32_t)read_size;
            }
            client_storage_buffer_ready(
                cli, request.id, buffer, read_size >= 0 ? STORAGE_OK : STORAGE_ERROR
            );
            return;
        }

        case FILE_WRITE: {
            Buffer* buffer = request.buffer;
            ssize_t written = write(file_fd, buffer->b, buffer->size);
            client_storage_buffer_ready(
                cli, request.id, buffer, written == (ssize_t)buffer->size ? STORAGE_OK : STORAGE_ERROR
            );
            return;
        }

        case FILE_COMMIT:
        case FILE_CLOSE:
            result = close(file_fd) == 0 ? STORAGE_OK : STORAGE_ERROR;
            file_fd = -1;
            file_id = 0;
            if (request.call == FILE_COMMIT && result == STORAGE_OK) {
                // Publish by ciphertext hash and preserve any already committed copy.
                sodium_bin2hex(name, sizeof(name), request.name.b, HASH_SIZE);
                if (linkat(directory_fd, staging_name, directory_fd, name, 0) != 0 && errno != EEXIST) {
                    result = STORAGE_ERROR;
                }
            }
            if (writing && unlinkat(directory_fd, staging_name, 0) != 0) {
                result = STORAGE_ERROR;
            }
            writing = false;
            client_storage_finished(cli, request.id, result);
            return;

        default:
            assert(0 && "unexpected integration test file operation");
    }
}
