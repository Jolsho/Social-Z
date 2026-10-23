/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "client.h"
#include "blob/blob_put.h"
#include "crypto/encrypted_blob.h"
#include "networking/context.h"
#include "networking/dispatch.h"
#include "sz_client/limits.h"
#include "sz_common/hash.h"
#include <sodium.h>
#include <stdlib.h>
#include <string.h>

typedef struct BlobUpload {
    Request         request;
    const uint8_t*  ciphertext; // Borrowed source; the host only sees pooled copies.
    Buffer          owned; // Optional owned ciphertext source, released by upload cleanup.
    BufferPool*     owned_pool; // NULL selects heap storage.
    size_t          offset;
    StorageID       file;
    ContextID       context;
    FileReadyCallback file_ready;
    void*           file_context;
    bool            read_ready;

    BlobPutCallback ready;
    void*           ready_context;
    int             result; // Defaults to failure; only a verified STORED reply changes it.
} BlobUpload;

static void release_upload(struct Client* cli, BlobUpload* upload) {
    BlobPutCallback ready = upload->ready;
    void* context = upload->ready_context;
    ContextID id = upload->context;
    int result = upload->result;

    if (upload->file) {
        FileSession* file = &cli->fs.sessions[upload->file];
        file->on_ready = upload->file_ready;
        file->context = upload->file_context;
        file->buffer = NULL;
    }
    if (upload->owned.b) {
        sodium_memzero(upload->owned.b, upload->owned.cap);
        if (upload->owned_pool) {
            buffer_pool_push(upload->owned_pool, upload->owned.b, upload->owned.cap);
        } else {
            free(upload->owned.b);
        }
    }
    free(upload);

    // Operation ownership has ended. The next step can queue work without retaining this state.
    if (ready) {
        ready(cli, id, result, context);
    }
}

CleanupResult blob_put_cleanup(struct Client* cli, ContextID id) {
    // The filesystem read must return before its callback state can be freed.
    if (cli->net.states[id].send_owner == BUFFER_FILESYSTEM) {
        return CLEANUP_WAIT;
    }
    BlobUpload* upload = cli->net.states[id].context;
    if (upload) {
        release_upload(cli, upload);
    }
    return CLEANUP_DONE;
}

static void upload_file_read_callback(struct Client* cli, StorageID file, void* context) {
    BlobUpload* upload = context;
    ContextID id = upload->context;
    RequestContext* state = &cli->net.states[id];
    state->send_owner = BUFFER_CLIENT;
    if (state->state == CON_CLOSING) {
        // Cleanup was deferred. No context reuse or buffer release was allowed before this read.
        release_upload(cli, upload);
        networker_cleanup_done(&cli->net, id);
        return;
    }

    size_t expected = upload->request.data.blob.ciphertext_size - upload->offset;
    if (expected > 64 * 1024) {
        expected = 64 * 1024;
    }
    if (cli->fs.sessions[file].result != STORAGE_OK ||
        cli->net.send_buffers[id].size != expected) {
        networker_cancel_request(&cli->net, id);
        return;
    }
    upload->read_ready = true;
}

static int start_upload(
    struct Client* cli, const HashT* label,
    const uint8_t* ciphertext, size_t size, const HashT* hash,
    StorageID file, ContextID* id
) {
    if (!cli || !cli->logged_in || !label || !size ||
        size > SZ_PACKAGE_CIPHERTEXT_MAX || !hash || !id) {
        return CLIENT_ERR;
    }

    ContextID context = networker_new_context(&cli->net);
    if (!valid_id(context)) {
        return CLIENT_CONN_BUSY;
    }
    RequestContext* state = &cli->net.states[context];
    state->handler_id = HANDLER_ID_BLOB_PUT;
    BlobUpload* upload = calloc(1, sizeof(*upload));
    state->context = upload;
    if (!upload) {
        networker_close_context(&cli->net, context);
        return CLIENT_ERR;
    }

    upload->ciphertext = ciphertext;
    upload->context = context;
    upload->result = CLIENT_ERR;
    upload->request.kind = REQUEST_BLOB_PUT;
    upload->request.data.blob = (BlobRequest){
        .owner = cli->keys.pub,
        .label = *label,
        .ciphertext_hash = *hash,
        .ciphertext_size = size,
    };
    if (sign_blob_request(&upload->request, &cli->keys.priv) != 0) {
        networker_close_context(&cli->net, context);
        return CLIENT_ERR;
    }

    if (file) {
        FileSession* source = &cli->fs.sessions[file];
        upload->file = file;
        upload->file_ready = source->on_ready;
        upload->file_context = source->context;
        source->on_ready = upload_file_read_callback;
        source->context = upload;
    }

    networker_start_sending(&cli->net, context);
    *id = context;
    return CLIENT_OK;
}

int blob_put(
    struct Client* cli, const HashT* label,
    const uint8_t* ciphertext, size_t size, const HashT* hash, ContextID* id
) {
    if (!ciphertext) {
        return CLIENT_ERR;
    }
    return start_upload(cli, label, ciphertext, size, hash, 0, id);
}

int blob_encrypt_in_place(Buffer* buffer, const Key* key, HashT* hash) {
    if (!buffer || !buffer->b || !key || !hash || !buffer->size) {
        return CLIENT_ERR;
    }
    size_t total = encrypted_blob_size(buffer->size);
    if (!total || total > buffer->cap) {
        return CLIENT_ERR;
    }

    BlobCrypt encryption = {0};
    uint8_t header[ENCRYPTED_BLOB_HEADER_SIZE];
    if (encrypt_blob_header(&encryption, header, key) != 0) {
        return CLIENT_ERR;
    }

    // Move plaintext behind all framing space. Forward encryption then consumes that gap,
    // so each expanded chunk stops before the next unread plaintext chunk.
    size_t plaintext_size = buffer->size;
    size_t gap = total - plaintext_size;
    memmove(buffer->b + gap, buffer->b, plaintext_size);
    memcpy(buffer->b, header, sizeof(header));
    size_t written = sizeof(header);
    for (size_t offset = 0; offset < plaintext_size;) {
        size_t take = plaintext_size - offset;
        if (take > CRYPT_RECORD_MAX) {
            take = CRYPT_RECORD_MAX;
        }
        memmove(buffer->b + written, buffer->b + gap + offset, take);
        Buffer chunk = {buffer->b + written, buffer->cap - written, (uint32_t)take};
        offset += take;
        if (encrypt_blob_chunk(&encryption, &chunk, offset == plaintext_size) != 0) {
            crypt_clear(&encryption.crypt);
            return CLIENT_ERR;
        }
        written += chunk.size;
    }
    buffer->size = (uint32_t)written;
    Hasher hasher = new_hasher();
    hash_update(&hasher, buffer->b, buffer->size);
    *hash = hash_finalize(&hasher);
    return CLIENT_OK;
}

int blob_put_plaintext(
    struct Client* cli, const HashT* label, Buffer* buffer,
    const Key* key, ContextID* id
) {
    HashT hash;
    if (!cli || !cli->logged_in || !label || !id ||
        blob_encrypt_in_place(buffer, key, &hash) != CLIENT_OK) {
        return CLIENT_ERR;
    }

    return blob_put_buffer(cli, label, buffer, &hash, &cli->pool, id);
}

int blob_put_buffer(
    struct Client* cli, const HashT* label, Buffer* buffer,
    const HashT* hash, BufferPool* pool, ContextID* id
) {
    if (!buffer || buffer->size > buffer->cap) {
        return CLIENT_ERR;
    }

    int result = blob_put(cli, label, buffer->b, buffer->size, hash, id);
    if (result == CLIENT_OK) {
        // Queuing cannot call the host before polling; install ownership before returning.
        BlobUpload* upload = cli->net.states[*id].context;
        upload->owned = *buffer;
        upload->owned_pool = pool;
        *buffer = (Buffer){0};
    }
    return result;
}

int blob_put_file(
    struct Client* cli, const HashT* label, StorageID file,
    const HashT* hash, ContextID* id
) {
    if (!cli || !file || file >= FS_SESSION_CAP) {
        return CLIENT_ERR;
    }
    const FileSession* source = &cli->fs.sessions[file];
    if (source->state != FS_IDLE || !source->readable || source->canceled ||
        source->size > SZ_PACKAGE_CIPHERTEXT_MAX) {
        return CLIENT_ERR;
    }
    return start_upload(cli, label, NULL, (size_t)source->size, hash, file, id);
}

void blob_put_on_complete(
    struct Client* cli, ContextID id, BlobPutCallback ready, void* context
) {
    assert(valid_id(id));
    RequestContext* state = &cli->net.states[id];
    assert(state->handler_id == HANDLER_ID_BLOB_PUT &&
        state->state != CON_DEAD && state->state != CON_CLOSING);
    BlobUpload* upload = state->context;
    upload->ready = ready;
    upload->ready_context = context;
}

int blob_put_send_next(struct Client* cli, ContextID id) {
    BlobUpload* upload = cli->net.states[id].context;
    return blob_upload_write_next(
        cli, id, &upload->request, upload->ciphertext, upload->file,
        &upload->offset, &upload->read_ready
    );
}

int blob_upload_write_next(
    struct Client* cli, ContextID id, const Request* request,
    const uint8_t* ciphertext, StorageID file, size_t* offset, bool* read_ready
) {
    RequestContext* state = &cli->net.states[id];
    Buffer* buffer = &cli->net.send_buffers[id];

    if (!state->request_started) {
        // Send the fixed header once; later turns append only raw ciphertext.
        if (buffer_ensure_min_cap(&cli->pool, buffer, BLOB_PUT_REQUEST_SIZE) != CLIENT_OK) {
            return CLIENT_ERR;
        }
        buffer->size = marshal_blob_request(buffer->b, request);
        if (request_begin(cli, id) != CLIENT_OK) {
            return CLIENT_ERR;
        }
        state->request_started = true;
    } else {
        // Bound each body write to 64 KiB, independently of encrypted chunk boundaries.
        size_t take = request->data.blob.ciphertext_size - *offset;
        if (take > 64 * 1024) {
            take = 64 * 1024;
        }
        if (buffer_ensure_min_cap(&cli->pool, buffer, (uint32_t)take) != CLIENT_OK) {
            return CLIENT_ERR;
        }
        if (file) {
            if (!*read_ready) {
                buffer->size = (uint32_t)take;
                state->send_owner = BUFFER_FILESYSTEM;
                filesystem_read(&cli->fs, file, *offset, buffer);
                return CLIENT_OK;
            }
            *read_ready = false;
        } else {
            memcpy(buffer->b, ciphertext + *offset, take);
            buffer->size = (uint32_t)take;
        }
        *offset += buffer->size;
    }

    // Install ownership before the callback, which may return this buffer immediately.
    state->send_owner = BUFFER_TRANSPORT;
    if (request_write(cli, id, buffer) != CLIENT_OK) {
        state->send_owner = BUFFER_CLIENT;
        return CLIENT_ERR;
    }
    if (*offset != request->data.blob.ciphertext_size) {
        return CLIENT_OK;
    }

    // End may synchronously finish the operation; do not touch its fields afterward.
    networker_stop_sending(&cli->net, id);
    return request_end(cli, id);
}

int blob_put_handle_response(
    struct Client* cli, ContextID id, uint8_t* bytes,
    uint64_t size, uint64_t* consumed
) {
    *consumed = size;

    BlobPutStatus status;
    int result = CLIENT_ERR;
    if (size == BLOB_PUT_RESPONSE_SIZE && cli->net.states[id].state == CON_RECEIVING &&
        parse_blob_put_response(&status, bytes, size) == 0 && status == BLOB_PUT_STORED) {
        result = CLIENT_PARSE_DONE;
    }
    BlobUpload* upload = cli->net.states[id].context;
    upload->result = result;
    networker_close_context(&cli->net, id);
    return result;
}
