/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "client.h"
#include "operations/blob_file.h"
#include "operations/blob.h"
#include "codec/encrypted_blob_reader.h"
#include "networking/dispatch.h"
#include "networking/context.h"
#include "sz_client/limits.h"
#include "sz_common/hash.h"
#include <stdlib.h>
#include <sodium.h>

typedef struct BlobDownload {
    ContextID network;
    StorageID file;
    Key owner, key;
    HashT label, hash;
    EncryptedBlobReader reader;
    Hasher hasher;
    uint64_t slice_remaining; // Retained host input resumes without another transport header.
    bool started, verified;

    Buffer buffers[2]; // One decrypts in place while the other is owned by a file write.
    int filling, writing, waiting; // -1 means no outstanding/queued plaintext write.
    StorageResult result;
    FileReadyCallback ready;
    void* context;
} BlobDownload;

static void blob_file_ready_callback(struct Client* cli, StorageID id, void* context);

// No filesystem call owns either buffer when this hands the session back to the caller.
static void finish_blob_download(struct Client* cli, StorageID id, BlobDownload* download) {
    FileSession* session = &cli->fs.sessions[id];
    FileReadyCallback ready = download->ready;
    void* context = download->context;
    ContextID network = download->network;
    if (download->result != STORAGE_OK) {
        session->result = download->result;
    }
    session->on_ready = ready;
    session->context = context;
    session->buffer = NULL;

    for (size_t i = 0; i < 2; i++) {
        Buffer* buffer = &download->buffers[i];
        if (buffer->b) {
            sodium_memzero(buffer->b, buffer->cap);
            buffer_pool_push(&cli->pool, buffer->b, buffer->cap);
        }
    }
    sodium_memzero(download, sizeof(*download));
    free(download);

    // Operation resources are gone; release networking without canceling the transferred file.
    networker_cleanup_done(&cli->net, network);
    ready(cli, id, context);
}

CleanupResult blob_file_cleanup(struct Client* cli, ContextID id) {
    BlobDownload* download = cli->net.states[id].context;
    if (!download) {
        return CLEANUP_DONE;
    }
    if (download->result == STORAGE_OK) {
        download->result = STORAGE_ERROR;
    }
    // Keep download attached while cancellation waits for file I/O and close completion.
    filesystem_cancel(&cli->fs, download->file);
    return CLEANUP_WAIT;
}

static void blob_file_ready_callback(struct Client* cli, StorageID id, void* context) {
    BlobDownload* download = context;
    FileSession* session = &cli->fs.sessions[id];

    if (session->call == FILE_CLOSE || session->canceled) {
        finish_blob_download(cli, id, download);
        return;
    }

    if (session->call == FILE_OPEN && session->mode == STORAGE_READ &&
        session->result == STORAGE_NOT_FOUND) {
        // Recover if the host unexpectedly lost an indexed file. The failed session is terminal.
        download->file = filesystem_open(
            &cli->fs, STORAGE_CREATE, NULL, blob_file_ready_callback, download
        );
        if (download->file) {
            return;
        }
    }
    if (session->result != STORAGE_OK) {
        download->result = session->result;
        if (session->state == FS_FINISHED) {
            finish_blob_download(cli, id, download);
        } else {
            networker_cancel_request(&cli->net, download->network);
        }
        return;
    }

    switch (session->call) {
        case FILE_OPEN:
            if (session->mode == STORAGE_READ) {
                finish_blob_download(cli, id, download);
            } else {
                blob_send_get(cli, download->network, &download->owner, &download->label);
            }
            return;

        case FILE_WRITE: {
            int returned = download->writing;
            download->writing = -1;
            session->buffer = NULL;
            if (download->waiting >= 0) {
                // Submit the waiting plaintext before reusing the returned buffer for decryption.
                download->writing = download->waiting;
                download->waiting = -1;
                download->filling = returned;
                filesystem_write(&cli->fs, id, &download->buffers[download->writing]);
            } else if (download->verified) {
                filesystem_commit(&cli->fs, id, &download->hash);
            }
            if (!download->verified) {
                networker_resume_response(&cli->net, download->network);
            }
            return;
        }

        case FILE_COMMIT:
            // Commit closes staging. Open a pinned cache reader for the caller.
            download->file = filesystem_open(
                &cli->fs, STORAGE_READ, &download->hash, blob_file_ready_callback, download
            );
            if (!download->file) {
                download->result = STORAGE_ERROR;
                finish_blob_download(cli, id, download);
            }
            return;

        default:
            assert(!"Unexpected download file completion");
    }
}

int blob_get_file(
    struct Client* cli, const Key* owner, const HashT* label,
    const HashT* hash, const Key* key,
    FileReadyCallback ready, void* context, ContextID* id
) {
    if (!cli || !owner || !label || !hash || !key || !ready || !id) {
        return CLIENT_ERR;
    }
    ContextID network = networker_new_context(&cli->net);
    if (network < 1) {
        return CLIENT_CONN_BUSY;
    }
    BlobDownload* download = calloc(1, sizeof(*download));
    if (!download) {
        networker_close_context(&cli->net, network);
        return CLIENT_ERR;
    }
    *download = (BlobDownload){
        .network = network, .owner = *owner, .label = *label, .hash = *hash, .key = *key,
        .hasher = new_hasher(), .writing = -1, .waiting = -1,
        .ready = ready, .context = context,
    };
    // Reserve a file session before exposing any network request to the host.
    StorageMode mode = file_cache_contains(&cli->fs.cache, hash) ? STORAGE_READ : STORAGE_CREATE;
    download->file = filesystem_open(
        &cli->fs, mode, mode == STORAGE_READ ? hash : NULL, blob_file_ready_callback, download
    );
    if (!download->file) {
        sodium_memzero(download, sizeof(*download));
        free(download);
        networker_close_context(&cli->net, network);
        return CLIENT_CONN_BUSY;
    }

    RequestContext* state = &cli->net.states[network];
    state->handler_id = HANDLER_ID_BLOB_FILE;
    state->context = download;
    *id = network;
    return CLIENT_OK;
}

int blob_file_handle_response(
    struct Client* cli, ContextID id, uint8_t* bytes,
    uint64_t size, uint64_t* consumed
) {
    BlobDownload* download = cli->net.states[id].context;
    *consumed = 0;
    if (cli->net.states[id].state != CON_RECEIVING || !bytes || download->verified) {
        goto failed;
    }

    if (!download->slice_remaining) {
        // Every transport slice has the whole hash. Only the first also has the whole size.
        size_t prefix = HASH_SIZE + (download->started ? 0 : sizeof(uint64_t));
        if (size < prefix || memcmp(bytes, download->hash.b, HASH_SIZE) != 0) {
            goto failed;
        }
        if (!download->started) {
            memcpy(&download->reader.remaining, bytes + HASH_SIZE, sizeof(uint64_t));
            if (download->reader.remaining < ENCRYPTED_BLOB_HEADER_SIZE + ENCRYPTED_CHUNK_OVERHEAD ||
                download->reader.remaining > SZ_PACKAGE_CIPHERTEXT_MAX) {
                goto failed;
            }
            download->started = true;
        }
        download->slice_remaining = size - prefix;
        if (download->slice_remaining > download->reader.remaining) {
            goto failed;
        }
        *consumed = prefix;
    } else if (size > download->slice_remaining) {
        goto failed;
    }

    while (*consumed < size) {
        Buffer* buffer = &download->buffers[download->filling];
        if (buffer_ensure_min_cap(
                &cli->pool, buffer, CRYPT_RECORD_MAX + ENCRYPTED_CHUNK_OVERHEAD
            ) != CLIENT_OK) {
            goto failed;
        }
        size_t accepted = 0;
        int result = parse_encrypted_blob(
            &download->reader, &download->key, buffer,
            bytes + *consumed, (size_t)(size - *consumed), &accepted
        );
        if (result == ENCRYPTED_BLOB_ERR) {
            goto failed;
        }
        hash_update(&download->hasher, bytes + *consumed, accepted);
        *consumed += accepted;
        download->slice_remaining -= accepted;
        if (result == ENCRYPTED_BLOB_MORE) {
            continue;
        }

        if (result == ENCRYPTED_BLOB_DONE) {
            HashT actual = hash_finalize(&download->hasher);
            if (!hash_is_equal(&actual, &download->hash)) {
                goto failed;
            }
            download->verified = true;
        }
        if (download->writing < 0) {
            download->writing = download->filling;
            download->filling ^= 1;
            filesystem_write(&cli->fs, download->file, buffer);
        } else {
            download->waiting = download->filling;
            networker_pause_response(&cli->net, id);
            break;
        }
    }
    return download->verified ? CLIENT_PARSE_DONE : CLIENT_OK;

failed:
    networker_cancel_request(&cli->net, id);
    return CLIENT_ERR;
}
