/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "client.h"
#include "package/node_package_fetch.h"
#include "networking/context.h"
#include "networking/dispatch.h"
#include <assert.h>
#include <sodium.h>

void node_packages_fetch_destroy(struct Client* cli, NodePackageFetch* fetch) {
    assert(!fetch->request);
    if (fetch->batch.b) {
        sodium_memzero(fetch->batch.b, fetch->batch.cap);
        buffer_pool_push(&cli->pool, fetch->batch.b, fetch->batch.cap);
    }
    *fetch = (NodePackageFetch){0};
}

CleanupResult node_packages_fetch_cleanup(struct Client* cli, ContextID id) {
    NodePackageFetch* fetch = cli->net.states[id].context;
    if (fetch->in_item_callback) {
        return CLEANUP_WAIT;
    }
    bool all_stored = fetch->result == CLIENT_PARSE_DONE;
    for (uint32_t i = 0; all_stored && i < fetch->count; i++) {
        all_stored = fetch->response.items[i] == PACKAGE_FETCH_STORED;
    }
    if (all_stored) {
        sodium_memzero(fetch->batch.b, fetch->batch.cap);
        buffer_pool_push(&cli->pool, fetch->batch.b, fetch->batch.cap);
        fetch->batch = (Buffer){0};
    }

    // Retain failed/mixed snapshots. The host may still own its separate send copy after this callback.
    fetch->request = 0;
    fetch->ready(cli, fetch, fetch->result, fetch->context);
    return CLEANUP_DONE;
}

static bool notify_node_package_item(
    struct Client* cli, ContextID id, uint32_t index, PackageFetchItemStatus status
) {
    NodePackageFetch* fetch = cli->net.states[id].context;
    if (fetch->on_item) {
        fetch->in_item_callback = true;
        fetch->on_item(cli, fetch, index, status, fetch->context);
        fetch->in_item_callback = false;
        if (cli->net.states[id].state == CON_CLOSING) {
            // Cancellation inside on_item could otherwise destroy this state while its callback still uses it.
            node_packages_fetch_cleanup(cli, id);
            networker_cleanup_done(&cli->net, id);
            return false;
        }
    }
    return true;
}

int node_packages_fetch_retry(struct Client* cli, NodePackageFetch* fetch) {
    if (!cli || !cli->logged_in || !fetch || fetch->request || !fetch->ready || !fetch->batch.size) {
        return CLIENT_ERR;
    }
    ContextID id = networker_new_context(&cli->net);
    if (!valid_id(id)) {
        return CLIENT_CONN_BUSY;
    }
    fetch->request = id;
    fetch->result = CLIENT_ERR;
    fetch->frame_size = fetch->pending = 0;
    fetch->initial_received = false;
    fetch->response = (PackageFetchResponse){0};
    cli->net.states[id].handler_id = HANDLER_ID_NODE_PACKAGE_FETCH;
    cli->net.states[id].context = fetch;
    networker_start_sending(&cli->net, id);
    return CLIENT_OK;
}

int node_packages_fetch(
    struct Client* cli, NodePackageFetch* fetch, const HashT* voucher_hashes, uint32_t count,
    NodePackageItemCallback on_item, NodePackageFetchCallback ready, void* context
) {
    if (!cli || !cli->logged_in || !fetch || fetch->ready || !voucher_hashes ||
        !count || count > PACKAGE_FETCH_MAX_COUNT || !ready) {
        return CLIENT_ERR;
    }
    Request request = {.kind = REQUEST_FETCH_PACKAGES, .data.hash_batch = {
        .owner = cli->keys.pub, .hashes = (HashT*)voucher_hashes, .count = count}};
    // Sign/marshal only read the caller's hashes; the pooled snapshot owns every byte needed by retries.
    if (sign_hash_batch_request(&request, &cli->keys.priv) != 0 ||
        buffer_ensure_min_cap(&cli->pool, &fetch->batch,
                              HASH_BATCH_REQUEST_BASE_SIZE + count * HASH_SIZE) != CLIENT_OK) {
        node_packages_fetch_destroy(cli, fetch);
        return CLIENT_ERR;
    }
    fetch->batch.size = (uint32_t)marshal_hash_batch_request(fetch->batch.b, &request);
    fetch->count = count;
    fetch->on_item = on_item;
    fetch->ready = ready;
    fetch->context = context;
    int result = node_packages_fetch_retry(cli, fetch);
    if (result != CLIENT_OK) {
        node_packages_fetch_destroy(cli, fetch);
    }
    return result;
}

int node_packages_fetch_send(struct Client* cli, ContextID id) {
    NodePackageFetch* fetch = cli->net.states[id].context;
    Buffer* buffer = &cli->net.send_buffers[id];
    if (buffer_ensure_min_cap(&cli->pool, buffer, fetch->batch.size) != CLIENT_OK) {
        return CLIENT_ERR;
    }
    memcpy(buffer->b, fetch->batch.b, fetch->batch.size);
    buffer->size = fetch->batch.size;
    networker_stop_sending(&cli->net, id);
    return context_send_request(&cli->net, id);
}

int node_packages_fetch_handle_response(
    struct Client* cli, ContextID id, uint8_t* bytes, uint64_t size, uint64_t* consumed
) {
    *consumed = size;
    NodePackageFetch* fetch = cli->net.states[id].context;
    uint64_t cursor = 0;
    if (cli->net.states[id].state != CON_RECEIVING) {
        goto failed;
    }

    while (cursor < size) {
        size_t target = PACKAGE_FETCH_COMPLETION_SIZE;
        if (!fetch->initial_received) {
            target = PACKAGE_FETCH_INITIAL_HEADER_SIZE;
            if (fetch->frame_size >= target) {
                // The batch status occupies bytes 4..5. Denial has no item array; accepted count is ours.
                bool denied = fetch->frame[4] == 0 &&
                              fetch->frame[5] == PACKAGE_FETCH_BATCH_DENIED;
                target += denied ? 0 : 2 * fetch->count;
            }
        }
        size_t take = target - fetch->frame_size;
        if (take > size - cursor) {
            take = (size_t)(size - cursor);
        }
        memcpy(fetch->frame + fetch->frame_size, bytes + cursor, take);
        fetch->frame_size += take;
        cursor += take;
        if (fetch->frame_size < target) {
            return CLIENT_OK;
        }

        if (!fetch->initial_received) {
            bool denied = fetch->frame[4] == 0 && fetch->frame[5] == PACKAGE_FETCH_BATCH_DENIED;
            if (!denied &&
                fetch->frame_size < PACKAGE_FETCH_INITIAL_HEADER_SIZE + 2 * fetch->count) {
                continue; // The header is complete; gather this request's bounded item array next.
            }
            if (parse_package_fetch_initial(&fetch->response, fetch->count,
                                            fetch->frame, fetch->frame_size) != 0) {
                goto failed;
            }
            fetch->initial_received = true;
            fetch->frame_size = 0;
            if (denied) {
                if (cursor != size) {
                    goto failed;
                }
                fetch->result = CLIENT_DENIED;
                networker_close_context(&cli->net, id);
                return CLIENT_DENIED;
            }
            for (uint32_t i = 0; i < fetch->count; i++) {
                fetch->pending += fetch->response.items[i] == PACKAGE_FETCH_PENDING;
            }
            if (!fetch->pending && cursor != size) {
                goto failed;
            }
            for (uint32_t i = 0; i < fetch->count; i++) {
                if (!notify_node_package_item(cli, id, i, fetch->response.items[i])) {
                    return CLIENT_ERR;
                }
            }
        } else {
            PackageFetchCompletion completion;
            if (parse_package_fetch_completion(&completion, &fetch->response,
                                               fetch->frame, fetch->frame_size) != 0 ||
                (fetch->pending == 1 && cursor != size)) {
                goto failed;
            }
            fetch->response.items[completion.index] = completion.status;
            fetch->pending--;
            fetch->frame_size = 0;
            if (!notify_node_package_item(cli, id, completion.index, completion.status)) {
                return CLIENT_ERR;
            }
        }
        if (!fetch->pending) {
            fetch->result = CLIENT_PARSE_DONE;
            networker_close_context(&cli->net, id);
            return CLIENT_PARSE_DONE;
        }
    }
    return CLIENT_OK;

failed:
    networker_close_context(&cli->net, id);
    return CLIENT_ERR;
}
