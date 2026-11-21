/*
 * Copyright (c) 2026 Jolsho
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "client.h"
#include "sz_client/client.h"
#include "sz_client/limits.h"
#include "networking/dispatch.h"
#include "inbox/voucher_page_pass.h"
#include "inbox/inbox_requests.h"
#include <stdlib.h>


struct Client* init_client(uint64_t file_cache_budget) {
    struct Client* cs = calloc(1, sizeof(*cs));
    if (!cs) {
        return NULL;
    }
    cs->wrld.bvh.root = cs->wrld.bvh.free_list = BVH_NULL;
    cs->wrld.focused = ENTITY_ID_INVALID;
    // A full 64 KiB blob needs its 28-byte envelope and 21-byte chunk framing; round up for alignment.
    if (filesystem_init(&cs->fs, cs, file_cache_budget) != HT_SUCCESS ||
        buffer_pool_init(&cs->pool, 256, 1024, 4096, 256, 65536 + 64, 64) != 0 ||
        store_setup(&cs->blob_store, SZ_CIPHERTEXT_CACHE_BUDGET) != STORE_OK ||
        init_networker(&cs->net) != CLIENT_OK) {
        destroy_client(cs);
        return NULL;
    }
    cs->net.pool = &cs->pool;
    cs->net.client = cs;
    cs->net.handlers = handlers;
    cs->net.handlers_count = HANDLER_ID_CAP;
    return cs;
}

bool client_poll(struct Client* cli) {
    if (!cli) {
        return false;
    }

    filesystem_poll(&cli->fs);
    bool network_pending = networker_poll(&cli->net);
    return filesystem_has_work(&cli->fs) || network_pending;
}

void client_storage_ready(
    struct Client* cli, StorageID id, StorageResult result, uint64_t size
) {
    filesystem_ready(&cli->fs, id, result, size);
}

void client_storage_buffer_ready(
    struct Client* cli, StorageID id, Buffer* buffer, StorageResult result
) {
    filesystem_buffer_ready(&cli->fs, id, buffer, result);
}

void client_storage_finished(struct Client* cli, StorageID id, StorageResult result) {
    filesystem_finished(&cli->fs, id, result);
}

int client_parse_response(
    struct Client* cli, ContextID id, uint8_t* bytes,
    uint64_t size, uint64_t* consumed
) {
    return networker_parse_response(cli ? &cli->net : NULL, id, bytes, size, consumed);
}

void client_return_buffer(struct Client* cli, Buffer* buffer) {
    networker_return_buffer(cli ? &cli->net : NULL, buffer);
}

int client_cancel_request(struct Client* cli, ContextID id) {
    return networker_cancel_request(cli ? &cli->net : NULL, id);
}

int client_request_failed(struct Client* cli, ContextID id) {
    return networker_request_failed(cli ? &cli->net : NULL, id);
}

void destroy_client(struct Client* cli) {
    if (!cli) {
        return;
    }
    if (cli->inbox.reply_pass) {
        inbox_cancel_reply_pass(cli);
    }
    if (cli->voucher_pass) {
        cli->voucher_pass->closing = true;
        voucher_page_pass_cancel(cli, cli->voucher_pass);
    }
    filesystem_destroy(&cli->fs);
    destroy_networker(&cli->net);
    inbox_destroy(&cli->inbox);
    voucher_inbox_destroy(&cli->voucher_inbox);
    store_destroy(&cli->blob_store);
    buffer_pool_destroy(&cli->pool);
    feed_collection_destroy(&cli->feeds);
    contact_list_destroy(&cli->contacts);
    free(cli->pending_contacts.permissions);
    free(cli->wrld.bvh.nodes);
    free(cli->wrld.bvh.entity_to_leaf);
    volatile uint8_t* bytes = (volatile uint8_t*)cli;
    for (size_t i = 0; i < sizeof(*cli); i++) {
        bytes[i] = 0;
    }
    free(cli);
}
