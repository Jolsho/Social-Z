/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "response_test.h"
#include "client.h"
#include "blob/blob_get.h"
#include "networking/context.h"
#include "sz_common/hash.h"
#include <assert.h>

static Buffer* pending;
static Request sent;

int request_begin(struct Client* cli, ContextID id) {
    (void)cli;
    (void)id;
    return CLIENT_OK;
}

int request_end(struct Client* cli, ContextID id) {
    (void)cli;
    (void)id;
    return CLIENT_OK;
}

void request_abort(struct Client* cli, ContextID id) {
    (void)cli;
    (void)id;
}

int request_write(struct Client* cli, ContextID id, struct Buffer* buffer) {
    assert(!pending && buffer == &cli->net.send_buffers[id]);
    assert(cli->net.states[id].send_owner == BUFFER_TRANSPORT);
    assert(parse_request(&sent, buffer->b, buffer->size) == 0);
    pending = buffer;
    return CLIENT_OK;
}

int main(void) {
    struct Client* cli = init_client(0);
    assert(cli);
    Key owner = {{1}};
    HashT label = {{2}};
    uint8_t payload[] = {3, 4, 5, 6};
    Hasher hasher = new_hasher();
    hash_update(&hasher, payload, sizeof(payload));
    HashT hash = hash_finalize(&hasher);

    ContextID id;
    assert(blob_get(cli, &owner, &label, &id) == CLIENT_OK);
    assert(sent.kind == REQUEST_BLOB_GET);
    assert(memcmp(sent.data.blob.owner.b, owner.b, KEY_SIZE) == 0);
    assert(hash_is_equal(&sent.data.blob.label, &label));
    uint8_t request[BLOB_GET_REQUEST_SIZE];
    memcpy(request, pending->b, sizeof(request));

    uint8_t chunk[BLOB_GET_HEADER_SIZE + 2];
    uint64_t size = sizeof(payload);
    marshal_blob_get_header(chunk, &hash, size);
    memcpy(chunk + BLOB_GET_HEADER_SIZE, payload, 2);
    assert(test_parse_response(cli, id, chunk, sizeof(chunk)) == CLIENT_OK);
    memset(chunk, 0, sizeof(chunk));

    memcpy(chunk, payload + 2, 2);
    assert(test_parse_response(cli, id, chunk, 2) == CLIENT_PARSE_DONE);
    memset(chunk, 0, sizeof(chunk));
    StoreItem* item = store_get_item(&cli->blob_store, &hash);
    assert(item && item->received == size && memcmp(item->b, payload, size) == 0);

    // Completion keeps the host's original buffer and context reserved until return.
    assert(cli->net.states[id].state == CON_CLOSING && cli->net.states[id].send_owner == BUFFER_TRANSPORT);
    assert(memcmp(pending->b, request, sizeof(request)) == 0);
    ContextID other = networker_new_context(&cli->net);
    assert(valid_id(other) && other != id);
    networker_close_context(&cli->net, other);
    client_return_buffer(cli, pending);
    pending = NULL;
    assert(test_parse_response(cli, id, chunk, 2) == CLIENT_ERR);

    // Both terminal statuses preserve cached data and wait for the host's send buffer.
    for (int test = 0; test < 18; test++) {
        int scenario = test % 9;
        BlobGetStatus status = test < 9 ? BLOB_GET_NOT_FOUND : BLOB_GET_PENDING;
        int terminal = test < 9 ? CLIENT_NOT_FOUND : CLIENT_PENDING;
        assert(blob_get(cli, &owner, &label, &id) == CLIENT_OK);
        uint8_t response[BLOB_GET_RESPONSE_SIZE + 1] = {0};
        size_t length = marshal_blob_get_response(response, status);
        HashT partial_hash = {{9}};
        if (scenario == 1) {
            response[1] = 2;
        } else if (scenario == 2) {
            response[3] = REQUEST_BLOB_PUT;
        } else if (scenario == 3) {
            response[5] = 99;
        } else if (scenario == 4) {
            length--;
        } else if (scenario == 5) {
            length++;
        } else if (scenario == 6) {
            marshal_blob_get_header(chunk, &partial_hash, size);
            memcpy(chunk + BLOB_GET_HEADER_SIZE, payload, 2);
            assert(test_parse_response(cli, id, chunk, sizeof(chunk)) == CLIENT_OK);
        }

        if (scenario == 0) {
            assert(test_parse_response(cli, id, response, 3) == CLIENT_OK);
        } else if (scenario == 4) {
            assert(test_parse_response(cli, id, response, length) == CLIENT_OK);
        }
        int result = scenario == 0 ? test_parse_response(cli, id, response + 3, length - 3)
            : scenario == 4 || scenario == 7 ? client_request_failed(cli, id)
            : test_parse_response(cli, id, scenario == 8 ? NULL : response, length);
        if (scenario == 0) {
            assert(result == terminal);
        } else {
            assert(result < 0 && result != CLIENT_NOT_FOUND && result != CLIENT_PENDING);
        }
        assert(!ht_lookup(&cli->blob_store.table, &partial_hash));
        assert(store_get_item(&cli->blob_store, &hash) == item);
        assert(memcmp(item->b, payload, size) == 0);
        assert(cli->net.states[id].state == CON_CLOSING && !cli->net.states[id].context);
        client_return_buffer(cli, pending);
        pending = NULL;
        assert(cli->net.states[id].state == CON_DEAD);
    }

    // A bad continuation clears partial assembly without releasing the host's buffer.
    store_erase_item(&cli->blob_store, &hash);
    assert(blob_get(cli, &owner, &label, &id) == CLIENT_OK);
    marshal_blob_get_header(chunk, &hash, size);
    memcpy(chunk + BLOB_GET_HEADER_SIZE, payload, 2);
    assert(test_parse_response(cli, id, chunk, sizeof(chunk)) == CLIENT_OK);
    chunk[0] = payload[2] ^ 1;
    chunk[1] = payload[3];
    assert(test_parse_response(cli, id, chunk, 2) == CLIENT_ERR);
    assert(!ht_lookup(&cli->blob_store.table, &hash));
    assert(cli->net.states[id].state == CON_CLOSING);
    client_return_buffer(cli, pending);
    pending = NULL;

    // The host can return the send buffer before any response arrives.
    assert(blob_get(cli, &owner, &label, &id) == CLIENT_OK);
    client_return_buffer(cli, pending);
    pending = NULL;
    assert(test_parse_response(cli, id, NULL, 0) == CLIENT_ERR);
    assert(cli->net.states[id].state == CON_DEAD);

    destroy_client(cli);
    return 0;
}
