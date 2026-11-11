/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "client.h"
#include "package/package_load.h"
#include "blob/blob_get.h"
#include "crypto/encrypted_blob_reader.h"
#include "package/package_codec.h"
#include "networking/dispatch.h"
#include "networking/context.h"
#include "sz_client/limits.h"
#include "sz_common/hash.h"
#include <stdlib.h>
#include <sodium.h>

typedef struct PackageLoad {
    ContextID network;
    StorageID file;
    Key owner, key;
    HashT hash;
    EncryptedBlobReader reader;
    Hasher hasher;
    uint64_t slice_remaining; // Retained host input resumes without another transport header.
    bool started, verified;

    Buffer buffers[2]; // One decrypts in place while the other is owned by a file write.
    int filling, writing, waiting; // -1 means no outstanding/queued plaintext write.

    PackageFile staging;
    PackageFile* destination;
    uint32_t parsed; // Number of blob descriptors read from the size table.
    enum {
        PACKAGE_FETCH, // Cache lookup or download, followed by commit and reopen.
        PACKAGE_HEADER,
        PACKAGE_SIZES,
    } phase;
    StorageResult result;
    FileReadyCallback ready;
    void* context;
} PackageLoad;

static void package_file_ready_callback(struct Client* cli, StorageID id, void* context);

// No filesystem call owns either buffer when this hands the session back to the caller.
static void finish_package_load(struct Client* cli, StorageID id, PackageLoad* load) {
    FileSession* session = &cli->fs.sessions[id];
    FileReadyCallback ready = load->ready;
    void* context = load->context;
    ContextID network = load->network;
    if (load->result != STORAGE_OK) {
        session->result = load->result;
        free(load->staging.blobs);
    } else {
        *load->destination = load->staging;
    }
    session->on_ready = ready;
    session->context = context;
    session->buffer = NULL;

    for (size_t i = 0; i < 2; i++) {
        Buffer* buffer = &load->buffers[i];
        if (buffer->b) {
            sodium_memzero(buffer->b, buffer->cap);
            buffer_pool_push(&cli->pool, buffer->b, buffer->cap);
        }
    }
    sodium_memzero(load, sizeof(*load));
    free(load);

    // Operation resources are gone; release networking without canceling the transferred file.
    networker_cleanup_done(&cli->net, network);
    ready(cli, id, context);
}

CleanupResult package_file_cleanup(struct Client* cli, ContextID id) {
    PackageLoad* load = cli->net.states[id].context;
    if (!load) {
        return CLEANUP_DONE;
    }
    if (load->result == STORAGE_OK) {
        load->result = STORAGE_ERROR;
    }
    // Keep load attached while cancellation waits for file I/O and close completion.
    filesystem_cancel(&cli->fs, load->file);
    return CLEANUP_WAIT;
}

static void package_file_ready_callback(struct Client* cli, StorageID id, void* context) {
    PackageLoad* load = context;
    FileSession* session = &cli->fs.sessions[id];

    if (session->call == FILE_CLOSE || session->canceled) {
        if (load->result == STORAGE_OK) {
            load->result = STORAGE_ERROR;
        }
        finish_package_load(cli, id, load);
        return;
    }

    if (load->phase == PACKAGE_FETCH &&
        session->call == FILE_OPEN && session->mode == STORAGE_READ &&
        session->result == STORAGE_NOT_FOUND) {
        // Recover if the host unexpectedly lost an indexed file. The failed session is terminal.
        load->file = filesystem_open(
            &cli->fs, STORAGE_CREATE, NULL, package_file_ready_callback, load
        );
        if (load->file) {
            return;
        }
    }
    if (session->result != STORAGE_OK) {
        load->result = session->result;
        if (session->state == FS_FINISHED) {
            finish_package_load(cli, id, load);
        } else {
            networker_cancel_request(&cli->net, load->network);
        }
        return;
    }

    switch (session->call) {
        case FILE_OPEN:
            if (session->mode == STORAGE_READ) {
                // The file is authenticated and pinned. Keep the same operation while indexing it.
                load->staging.file = id;
                load->phase = PACKAGE_HEADER;
                Buffer* scratch = &load->buffers[0];
                Buffer* spare = &load->buffers[1];
                if (spare->b) {
                    sodium_memzero(spare->b, spare->cap);
                    buffer_pool_push(&cli->pool, spare->b, spare->cap);
                    *spare = (Buffer){0};
                }
                if (session->size < PACKAGE_HEADER_SIZE ||
                    buffer_ensure_min_cap(&cli->pool, scratch, PACKAGE_HEADER_SIZE) != CLIENT_OK) {
                    networker_cancel_request(&cli->net, load->network);
                    return;
                }
                scratch->size = PACKAGE_HEADER_SIZE; // Version, blob count, and creation time.
                filesystem_read(&cli->fs, id, 0, scratch);
            } else {
                blob_send_get(cli, load->network, &load->owner, &load->hash);
            }
            return;

        case FILE_WRITE: {
            int returned = load->writing;
            load->writing = -1;
            session->buffer = NULL;
            if (load->waiting >= 0) {
                // Submit the waiting plaintext before reusing the returned buffer for decryption.
                load->writing = load->waiting;
                load->waiting = -1;
                load->filling = returned;
                filesystem_write(&cli->fs, id, &load->buffers[load->writing]);
            } else if (load->verified) {
                filesystem_commit(&cli->fs, id, &load->hash);
            }
            if (!load->verified) {
                networker_resume_response(&cli->net, load->network);
            }
            return;
        }

        case FILE_COMMIT:
            // Commit closes staging. Open a pinned cache reader for the caller.
            load->file = filesystem_open(
                &cli->fs, STORAGE_READ, &load->hash, package_file_ready_callback, load
            );
            if (!load->file) {
                load->result = STORAGE_ERROR;
                finish_package_load(cli, id, load);
            }
            return;

        case FILE_READ: {
            Buffer* scratch = &load->buffers[0];
            uint64_t remaining = load->staging.blob_count - load->parsed;
            size_t expected = load->phase == PACKAGE_HEADER ? PACKAGE_HEADER_SIZE
                : (remaining < scratch->cap / 8 ? remaining : scratch->cap / 8) * 8;
            int parsed = PACKAGE_ERR;
            if (scratch->size == expected) {
                if (load->phase == PACKAGE_HEADER) {
                    parsed = parse_package_file_header(&load->staging, scratch->b, session->size);
                    load->phase = PACKAGE_SIZES;
                } else {
                    uint32_t count = (uint32_t)(expected / 8);
                    parsed = parse_package_file_sizes(
                        &load->staging, load->parsed, scratch->b, count, session->size
                    );
                    load->parsed += count;
                }
            }
            if (parsed == PACKAGE_ERR) {
                networker_cancel_request(&cli->net, load->network);
            } else if (parsed == PACKAGE_DONE) {
                finish_package_load(cli, id, load);
            } else {
                remaining = load->staging.blob_count - load->parsed;
                scratch->size =
                    (remaining < scratch->cap / 8 ? remaining : scratch->cap / 8) * 8;
                // Read complete size fields only; payload stays in the file.
                filesystem_read(&cli->fs, id, PACKAGE_HEADER_SIZE + (uint64_t)load->parsed * 8, scratch);
            }
            return;
        }

        default:
            assert(!"Unexpected load file completion");
    }
}

int package_get_file(
    struct Client* cli, const Key* owner, const HashT* hash, const Key* key,
    PackageFile* destination, FileReadyCallback ready, void* context, ContextID* id
) {
    assert(destination && !destination->file && !destination->blobs && ready);
    if (!cli || !owner || !hash || !key || !id) {
        return CLIENT_ERR;
    }
    ContextID network = networker_new_context(&cli->net);
    if (network < 1) {
        return CLIENT_CONN_BUSY;
    }
    PackageLoad* load = calloc(1, sizeof(*load));
    if (!load) {
        networker_close_context(&cli->net, network);
        return CLIENT_ERR;
    }
    *load = (PackageLoad){
        .network = network, .owner = *owner, .hash = *hash, .key = *key,
        .hasher = new_hasher(), .writing = -1, .waiting = -1,
        .ready = ready, .context = context, .destination = destination,
    };
    // Reserve a file session before exposing any network request to the host.
    StorageMode mode = file_cache_contains(&cli->fs.cache, hash) ? STORAGE_READ : STORAGE_CREATE;
    load->file = filesystem_open(
        &cli->fs, mode, mode == STORAGE_READ ? hash : NULL, package_file_ready_callback, load
    );
    if (!load->file) {
        sodium_memzero(load, sizeof(*load));
        free(load);
        networker_close_context(&cli->net, network);
        return CLIENT_CONN_BUSY;
    }

    RequestContext* state = &cli->net.states[network];
    state->handler_id = HANDLER_ID_PACKAGE_FILE;
    state->context = load;
    *id = network;
    return CLIENT_OK;
}

int package_file_handle_response(
    struct Client* cli, ContextID id, uint8_t* bytes,
    uint64_t size, uint64_t* consumed
) {
    PackageLoad* load = cli->net.states[id].context;
    *consumed = 0;
    if (cli->net.states[id].state != CON_RECEIVING || !bytes || load->verified ||
        load->phase != PACKAGE_FETCH) {
        goto failed;
    }

    if (!load->started && size == BLOB_GET_RESPONSE_SIZE) {
        BlobGetStatus status;
        if (parse_blob_get_response(&status, bytes, (size_t)size) != 0) {
            goto failed;
        }

        // End this lookup normally. Discard staging before reporting absence/pending to the file owner.
        *consumed = size;
        load->result = status == BLOB_GET_PENDING ? STORAGE_PENDING : STORAGE_NOT_FOUND;
        cli->net.states[id].request_started = false;
        networker_close_context(&cli->net, id);
        return status == BLOB_GET_PENDING ? CLIENT_PENDING : CLIENT_NOT_FOUND;
    }

    if (!load->slice_remaining) {
        // Every transport slice has the whole hash. Only the first also has the whole size.
        size_t prefix = HASH_SIZE + (load->started ? 0 : sizeof(uint64_t));
        if (size < prefix || memcmp(bytes, load->hash.b, HASH_SIZE) != 0) {
            goto failed;
        }
        if (!load->started) {
            memcpy(&load->reader.remaining, bytes + HASH_SIZE, sizeof(uint64_t));
            if (load->reader.remaining < ENCRYPTED_BLOB_HEADER_SIZE + ENCRYPTED_CHUNK_OVERHEAD ||
                load->reader.remaining > SZ_PACKAGE_CIPHERTEXT_MAX) {
                goto failed;
            }
            load->started = true;
        }
        load->slice_remaining = size - prefix;
        if (load->slice_remaining > load->reader.remaining) {
            goto failed;
        }
        *consumed = prefix;
    } else if (size > load->slice_remaining) {
        goto failed;
    }

    while (*consumed < size) {
        Buffer* buffer = &load->buffers[load->filling];
        if (buffer_ensure_min_cap(
                &cli->pool, buffer, CRYPT_RECORD_MAX + ENCRYPTED_CHUNK_OVERHEAD
            ) != CLIENT_OK) {
            goto failed;
        }
        size_t accepted = 0;
        int result = parse_encrypted_blob(
            &load->reader, &load->key, buffer,
            bytes + *consumed, (size_t)(size - *consumed), &accepted
        );
        if (result == ENCRYPTED_BLOB_ERR) {
            goto failed;
        }
        hash_update(&load->hasher, bytes + *consumed, accepted);
        *consumed += accepted;
        load->slice_remaining -= accepted;
        if (result == ENCRYPTED_BLOB_MORE) {
            continue;
        }

        if (result == ENCRYPTED_BLOB_DONE) {
            HashT actual = hash_finalize(&load->hasher);
            if (!hash_is_equal(&actual, &load->hash)) {
                goto failed;
            }
            load->verified = true;
            // Transport delivery ends here; local writes and metadata reads still own this context.
            cli->net.states[id].request_started = false;
        }
        if (load->writing < 0) {
            load->writing = load->filling;
            load->filling ^= 1;
            filesystem_write(&cli->fs, load->file, buffer);
        } else {
            load->waiting = load->filling;
            networker_pause_response(&cli->net, id);
            break;
        }
    }
    return load->verified ? CLIENT_PARSE_DONE : CLIENT_OK;

failed:
    networker_cancel_request(&cli->net, id);
    return CLIENT_ERR;
}

int package_file_read(
    struct Client* cli, const PackageFile* package, uint32_t blob, uint64_t offset,
    Buffer* buffer, FileReadyCallback ready, void* context
) {
    if (blob >= package->blob_count || offset > package->blobs[blob].size ||
        buffer->size > buffer->cap || cli->fs.sessions[package->file].state != FS_IDLE) {
        return CLIENT_ERR;
    }
    uint64_t remaining = package->blobs[blob].size - offset;
    if (buffer->size > remaining) {
        buffer->size = remaining;
    }

    FileSession* file = &cli->fs.sessions[package->file];
    file->on_ready = ready;
    file->context = context;
    filesystem_read(&cli->fs, package->file, package->blobs[blob].offset + offset, buffer);
    return CLIENT_OK;
}

void package_file_close(
    struct Client* cli, PackageFile* package, FileReadyCallback ready, void* context
) {
    StorageID id = package->file;
    assert(id && cli->fs.sessions[id].state == FS_IDLE);
    cli->fs.sessions[id].on_ready = ready;
    cli->fs.sessions[id].context = context;
    free(package->blobs);
    *package = (PackageFile){0};
    filesystem_close(&cli->fs, id);
}
