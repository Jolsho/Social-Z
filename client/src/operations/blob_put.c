/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "client.h"
#include "operations/blob_put.h"
#include "networking/context.h"
#include "networking/dispatch.h"
#include "sz_client/limits.h"
#include <stdlib.h>
#include <string.h>

typedef struct BlobUpload {
    Request request;
    const uint8_t* ciphertext; // Borrowed source; the host only sees pooled copies.
    size_t offset;
} BlobUpload;

void blob_put_cleanup(struct Client* cli, ContextID id) {
    free(cli->net.states[id].context);
}

int blob_put(
    struct Client* cli, const HashT* label,
    const uint8_t* ciphertext, size_t size, const HashT* hash, ContextID* id
) {
    if (!cli || !cli->logged_in || !label || !ciphertext || !size ||
        size > SZ_PACKAGE_CIPHERTEXT_MAX || !hash || !id) {
        return CLIENT_ERR;
    }

    ContextID context = networker_new_context(&cli->net);
    if (!valid_id(context)) {
        return CLIENT_CONN_BUSY;
    }
    ConState* state = &cli->net.states[context];
    state->handler_id = HANDLER_ID_BLOB_PUT;
    BlobUpload* upload = calloc(1, sizeof(*upload));
    state->context = upload;
    if (!upload) {
        networker_free_context(&cli->net, context);
        return CLIENT_ERR;
    }

    upload->ciphertext = ciphertext;
    upload->request.kind = REQUEST_BLOB_PUT;
    upload->request.data.blob = (BlobRequest){
        .owner = cli->keys.pub,
        .label = *label,
        .ciphertext_hash = *hash,
        .ciphertext_size = size,
    };
    if (sign_blob_request(&upload->request, &cli->keys.priv) != 0) {
        networker_free_context(&cli->net, context);
        return CLIENT_ERR;
    }

    state->state = CON_SENDING;
    networker_start_sending(&cli->net, context);
    *id = context;
    return CLIENT_OK;
}

int blob_put_send_next(struct Client* cli, ContextID id) {
    ConState* state = &cli->net.states[id];
    BlobUpload* upload = state->context;
    Buffer* buffer = &cli->net.send_buffers[id];

    if (!state->request_started) {
        // Send the fixed header once; later turns append only raw ciphertext.
        if (buffer_ensure_min_cap(&cli->pool, buffer, BLOB_PUT_REQUEST_SIZE) != CLIENT_OK) {
            return CLIENT_ERR;
        }
        buffer->size = marshal_blob_request(buffer->b, &upload->request);
        if (request_begin(cli, id) != CLIENT_OK) {
            return CLIENT_ERR;
        }
        state->request_started = true;
    } else {
        // Bound each body write to 64 KiB, independently of encrypted chunk boundaries.
        size_t take = upload->request.data.blob.ciphertext_size - upload->offset;
        if (take > 64 * 1024) {
            take = 64 * 1024;
        }
        if (buffer_ensure_min_cap(&cli->pool, buffer, (uint32_t)take) != CLIENT_OK) {
            return CLIENT_ERR;
        }
        memcpy(buffer->b, upload->ciphertext + upload->offset, take);
        buffer->size = (uint32_t)take;
        upload->offset += take;
    }

    // Install ownership before the callback, which may return this buffer immediately.
    state->send_owned = true;
    if (request_write(cli, id, buffer) != CLIENT_OK) {
        state->send_owned = false;
        return CLIENT_ERR;
    }
    if (upload->offset != upload->request.data.blob.ciphertext_size) {
        return CLIENT_OK;
    }

    // End may synchronously parse a reply and free upload; do not touch it afterward.
    networker_stop_sending(&cli->net, id);
    state->state = CON_RECEIVING;
    return request_end(cli, id);
}

int blob_put_handle_response(
    struct Client* cli, ContextID id, uint8_t* bytes, uint64_t size
) {
    BlobPutStatus status;
    int result = CLIENT_ERR;
    if (size == BLOB_PUT_RESPONSE_SIZE && cli->net.states[id].state == CON_RECEIVING &&
        parse_blob_put_response(&status, bytes, size) == 0 && status == BLOB_PUT_STORED) {
        result = CLIENT_PARSE_DONE;
    }
    networker_free_context(&cli->net, id);
    return result;
}
