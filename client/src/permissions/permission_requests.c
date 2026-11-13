/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "client.h"
#include "permissions/permission_requests.h"
#include "networking/context.h"
#include "networking/dispatch.h"
#include <stdlib.h>

typedef struct PermissionUpdate {
    RequestKind kind;
    int result; // Failure until the node confirms the whole batch.
    PermissionUpdateCallback ready;
    void* context;
} PermissionUpdate;

CleanupResult permissions_cleanup(struct Client* cli, ContextID id) {
    PermissionUpdate* update = cli->net.states[id].context;
    if (update) {
        PermissionUpdate saved = *update;
        free(update);
        if (saved.ready) {
            saved.ready(cli, id, saved.result, saved.context);
        }
    }
    return CLEANUP_DONE;
}

int permissions_send(struct Client* cli, ContextID id) {
    networker_stop_sending(&cli->net, id);
    return context_send_request(&cli->net, id);
}

int permissions_update(
    struct Client* cli, RequestKind kind, const HashT* hashes, uint32_t count,
    PermissionUpdateCallback ready, void* context, ContextID* id
) {
    if (!cli || !cli->logged_in || !hashes || !count || count > PERMISSION_BATCH_MAX_COUNT || !id ||
        (kind != REQUEST_NEW_PERMISSIONS && kind != REQUEST_REVOKE_PERMISSIONS)) {
        return CLIENT_ERR;
    }
    uint64_t size = HASH_BATCH_REQUEST_BASE_SIZE + (uint64_t)count * HASH_SIZE;
    if (size > cli->pool.buckets[BUFFER_BUCKETS - 1].buffer_size) {
        return CLIENT_ERR;
    }

    ContextID request_id = networker_new_context(&cli->net);
    if (!valid_id(request_id)) {
        return CLIENT_CONN_BUSY;
    }
    RequestContext* state = &cli->net.states[request_id];
    state->handler_id = HANDLER_ID_PERMISSIONS;
    PermissionUpdate* update = calloc(1, sizeof(*update));
    state->context = update;
    if (!update) {
        networker_close_context(&cli->net, request_id);
        return CLIENT_ERR;
    }
    update->kind = kind;
    update->result = CLIENT_ERR;

    Request request = {.kind = kind};
    // Signing and marshaling only read these borrowed hashes; neither retains the pointer.
    request.data.hash_batch = (HashBatch){.owner = cli->keys.pub,
        .hashes = (HashT*)hashes, .count = count};
    Buffer* buffer = &cli->net.send_buffers[request_id];
    if (sign_hash_batch_request(&request, &cli->keys.priv) != 0 ||
        buffer_ensure_min_cap(&cli->pool, buffer, (uint32_t)size) != CLIENT_OK) {
        networker_close_context(&cli->net, request_id);
        return CLIENT_ERR;
    }
    buffer->size = (uint32_t)marshal_hash_batch_request(buffer->b, &request);

    // Install completion only after setup succeeds; the host cannot run until polling.
    update->ready = ready;
    update->context = context;
    *id = request_id;
    networker_start_sending(&cli->net, request_id);
    return CLIENT_OK;
}

int permissions_handle_response(
    struct Client* cli, ContextID id, uint8_t* bytes, uint64_t size, uint64_t* consumed
) {
    *consumed = size;
    PermissionUpdate* update = cli->net.states[id].context;
    HashBatchStatus status;
    if (cli->net.states[id].state == CON_RECEIVING && size == HASH_BATCH_RESPONSE_SIZE &&
        parse_hash_batch_response(&status, update->kind, bytes, size) == 0 &&
        status == HASH_BATCH_APPLIED) {
        update->result = CLIENT_PARSE_DONE;
    }
    int result = update->result;
    networker_close_context(&cli->net, id);
    return result;
}
