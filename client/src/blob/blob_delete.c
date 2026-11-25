/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "client.h"
#include "blob/blob_delete.h"
#include "networking/context.h"
#include "networking/dispatch.h"
#include "sz_common/requests/requests.h"
#include <stdlib.h>

typedef struct BlobDelete {
    uint8_t reply[BLOB_DELETE_RESPONSE_SIZE];
    uint8_t received;
    int result;
    BlobDeleteCallback ready;
    void* context;
} BlobDelete;

int blob_delete(
    struct Client* cli, const HashT* label, BlobDeleteCallback ready, void* context, ContextID* id
) {
    if (!cli || !cli->logged_in || !label || !ready || !id) {
        return CLIENT_ERR;
    }

    Request request = {
        .kind = REQUEST_BLOB_DELETE,
        .data.blob = {.owner = cli->keys.pub, .label = *label},
    };
    if (sign_blob_request(&request, &cli->keys.priv) != 0) {
        return CLIENT_ERR;
    }

    ContextID request_id = networker_new_context(&cli->net);
    if (!valid_id(request_id)) {
        return CLIENT_CONN_BUSY;
    }
    RequestContext* state = &cli->net.states[request_id];
    state->handler_id = HANDLER_ID_BLOB_DELETE;

    Buffer* send = &cli->net.send_buffers[request_id];
    BlobDelete* deletion = malloc(sizeof(*deletion));
    if (!deletion || buffer_ensure_min_cap(&cli->pool, send, BLOB_DELETE_REQUEST_SIZE) != CLIENT_OK) {
        free(deletion);
        networker_close_context(&cli->net, request_id);
        return CLIENT_ERR;
    }

    *deletion = (BlobDelete){.result = CLIENT_ERR, .ready = ready, .context = context};
    state->context = deletion;
    send->size = (uint32_t)marshal_blob_request(send->b, &request);
    *id = request_id;
    networker_start_sending(&cli->net, request_id);
    return CLIENT_OK;
}

int blob_delete_handle_response(
    struct Client* cli, ContextID id, uint8_t* bytes, uint64_t size, uint64_t* consumed
) {
    RequestContext* state = &cli->net.states[id];
    BlobDelete* deletion = state->context;
    *consumed = size;

    // Response bytes belong to the host. Copy partial replies into the request context.
    if (state->state == CON_RECEIVING && size <= sizeof(deletion->reply) - deletion->received &&
        (bytes || !size)) {
        if (size) {
            memcpy(deletion->reply + deletion->received, bytes, size);
            deletion->received += (uint8_t)size;
        }
        if (deletion->received < sizeof(deletion->reply)) {
            return CLIENT_OK;
        }
        if (parse_blob_delete_response(deletion->reply, sizeof(deletion->reply)) == 0) {
            deletion->result = CLIENT_PARSE_DONE;
        }
    }

    int result = deletion->result;
    networker_close_context(&cli->net, id);
    return result;
}

CleanupResult blob_delete_cleanup(struct Client* cli, ContextID id) {
    BlobDelete* deletion = cli->net.states[id].context;
    if (deletion) {
        BlobDelete completed = *deletion;
        free(deletion);
        completed.ready(cli, id, completed.result, completed.context);
    }
    return CLEANUP_DONE;
}
