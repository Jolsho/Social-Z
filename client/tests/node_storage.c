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
#include <stdio.h>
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

typedef struct TestFile {
    int fd;
    bool open, temporary;
} TestFile;

// The integration fixture runs one file operation at a time on the client thread.
static StorageRequest pending;
static TestFile files[FS_SESSION_CAP];
static int directory_fd = -1;

void test_storage_use_directory(int directory) {
    assert(!pending.call);
    for (size_t i = 0; i < FS_SESSION_CAP; i++) {
        assert(!files[i].open);
    }
    directory_fd = directory;
}

static int queue_file(StorageRequest request) {
    if (directory_fd < 0) {
        return CLIENT_ERR;
    }
    assert(!pending.call && request.id > 0 && request.id < FS_SESSION_CAP);
    assert(files[request.id].open == (request.call != FILE_OPEN));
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
    return queue_file((StorageRequest){.call = FILE_SEAL, .id = id});
}

int storage_remove(struct Client* cli, StorageID id, const HashT* name) {
    (void)cli;
    (void)id;
    (void)name;
    return CLIENT_ERR;
}

static StorageResult file_size(int fd, uint64_t* size) {
    struct stat stat;
    if (fstat(fd, &stat) != 0) {
        return STORAGE_ERROR;
    }
    *size = (uint64_t)stat.st_size;
    return STORAGE_OK;
}

void test_storage_poll(struct Client* cli) {
    if (!pending.call) {
        return;
    }
    StorageRequest request = pending;
    pending.call = FILE_NONE;

    TestFile* file = &files[request.id];
    StorageResult result = STORAGE_OK;
    char name[2 * HASH_SIZE + 1];
    char staging_name[24];
    // Package preparation keeps the plaintext and ciphertext sessions open together.
    snprintf(staging_name, sizeof(staging_name), "incoming-%u", request.id);

    switch (request.call) {
        case FILE_OPEN: {
            bool temporary = request.mode == STORAGE_CREATE;
            int fd;
            if (temporary) {
                fd = openat(directory_fd, staging_name, O_CREAT | O_EXCL | O_RDWR | O_CLOEXEC, 0600);
            } else {
                sodium_bin2hex(name, sizeof(name), request.name.b, HASH_SIZE);
                fd = openat(directory_fd, name, O_RDONLY | O_CLOEXEC);
            }

            uint64_t size = 0;
            if (fd < 0) {
                result = !temporary && errno == ENOENT ? STORAGE_NOT_FOUND : STORAGE_ERROR;
            } else if (!temporary && file_size(fd, &size) != STORAGE_OK) {
                close(fd);
                result = STORAGE_ERROR;
            } else {
                *file = (TestFile){.fd = fd, .open = true, .temporary = temporary};
            }
            client_storage_ready(cli, request.id, result, size);
            return;
        }

        case FILE_READ: {
            Buffer* buffer = request.buffer;
            ssize_t read_size = pread(file->fd, buffer->b, buffer->size, (off_t)request.offset);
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
            ssize_t written = write(file->fd, buffer->b, buffer->size);
            client_storage_buffer_ready(
                cli, request.id, buffer, written == (ssize_t)buffer->size ? STORAGE_OK : STORAGE_ERROR
            );
            return;
        }

        case FILE_SEAL: {
            uint64_t size = 0;
            assert(file->temporary);
            result = file_size(file->fd, &size);
            client_storage_ready(cli, request.id, result, size);
            return;
        }

        case FILE_COMMIT:
        case FILE_CLOSE:
            result = close(file->fd) == 0 ? STORAGE_OK : STORAGE_ERROR;
            if (request.call == FILE_COMMIT && result == STORAGE_OK) {
                // Publish by ciphertext hash and preserve any already committed copy.
                sodium_bin2hex(name, sizeof(name), request.name.b, HASH_SIZE);
                if (linkat(directory_fd, staging_name, directory_fd, name, 0) != 0 && errno != EEXIST) {
                    result = STORAGE_ERROR;
                }
            }
            if (file->temporary && unlinkat(directory_fd, staging_name, 0) != 0) {
                result = STORAGE_ERROR;
            }
            *file = (TestFile){0};
            client_storage_finished(cli, request.id, result);
            return;

        default:
            assert(0 && "unexpected integration test file operation");
    }
}
