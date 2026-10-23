/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "response_test.h"
#include "client.h"
#include "permissions/permission_requests.h"
#include <sodium.h>
#include <stdlib.h>

static struct {
    Buffer* pending;
    RequestKind kind;
    size_t begins, writes, completions;
    int result, reject_stage;
    bool synchronous;
} host;

static void completed(struct Client* cli, ContextID id, int result, void* context) {
    assert(context == &host && cli->net.states[id].state == CON_CLOSING);
    host.completions++;
    host.result = result;
}

int request_begin(struct Client* cli, ContextID id) {
    (void)cli;
    (void)id;
    host.begins++;
    return host.reject_stage == 1 ? CLIENT_ERR : CLIENT_OK;
}

int request_write(struct Client* cli, ContextID id, Buffer* buffer) {
    assert(!host.pending && buffer == &cli->net.send_buffers[id]);
    host.writes++;
    if (host.reject_stage == 2) {
        return CLIENT_ERR;
    }
    HashT hashes[2];
    Request request = {.data.hash_batch = {.hashes = hashes, .capacity = 2}};
    assert(parse_request(&request, buffer->b, buffer->size) == 0);
    assert(request.kind == host.kind && request.data.hash_batch.count == 2);
    assert(memcmp(request.data.hash_batch.owner.b, cli->keys.pub.b, KEY_SIZE) == 0);
    assert(valid_hash_batch_request(&request));
    assert(hashes[0].b[0] == 1 && hashes[1].b[0] == 2);
    host.pending = buffer;
    return CLIENT_OK;
}

int request_end(struct Client* cli, ContextID id) {
    if (host.reject_stage == 3) {
        return CLIENT_ERR;
    }
    if (host.synchronous) {
        uint8_t response[HASH_BATCH_RESPONSE_SIZE];
        assert(marshal_hash_batch_response(response, host.kind, HASH_BATCH_APPLIED) == sizeof(response));
        assert(test_parse_response(cli, id, response, sizeof(response)) == CLIENT_PARSE_DONE);
    }
    return CLIENT_OK;
}

void request_abort(struct Client* cli, ContextID id) {
    (void)cli;
    (void)id;
}

static struct Client* setup(RequestKind kind) {
    memset(&host, 0, sizeof(host));
    host.kind = kind;
    struct Client* cli = init_client(0);
    assert(cli);
    uint8_t seed[32] = {1};
    assert(crypto_sign_seed_keypair(cli->keys.pub.b, cli->keys.priv.b, seed) == 0);
    cli->logged_in = true;
    return cli;
}

static void finish(struct Client* cli, ContextID id) {
    assert(host.completions == 1 && !cli->net.states[id].context);
    if (host.pending) {
        // A reply or cancellation may finish while the host retains the outgoing copy.
        assert(cli->net.states[id].state == CON_CLOSING);
        Buffer* buffer = host.pending;
        host.pending = NULL;
        client_return_buffer(cli, buffer);
    }
    assert(cli->net.states[id].state == CON_DEAD);
    destroy_client(cli);
}

static void response_cases(RequestKind kind) {
    for (int scenario = 0; scenario < 10; scenario++) {
        struct Client* cli = setup(kind);
        HashT hashes[2] = {{{1}}, {{2}}};
        ContextID id;
        host.synchronous = scenario == 9;
        assert(permissions_update(cli, kind, hashes, 2, completed, &host, &id) == CLIENT_OK);
        assert(!host.begins && !host.writes);
        memset(hashes, 0xa5, sizeof(hashes)); // Requests must not borrow their input hashes.
        client_poll(cli);
        assert(host.begins == 1 && host.writes == 1);
        if (scenario != 9) {
            assert(!host.completions);
            uint8_t response[HASH_BATCH_RESPONSE_SIZE + 1] = {0};
            size_t size = marshal_hash_batch_response(response, kind,
                scenario == 1 ? HASH_BATCH_REJECTED : HASH_BATCH_APPLIED);
            if (scenario == 2) {
                response[3] = kind == REQUEST_NEW_PERMISSIONS
                    ? REQUEST_REVOKE_PERMISSIONS : REQUEST_NEW_PERMISSIONS;
            } else if (scenario == 3) {
                response[5] = 99;
            } else if (scenario == 4) {
                size--;
            } else if (scenario == 5) {
                size++;
            } else if (scenario == 6) {
                response[1] = 2;
            }
            if (scenario == 7) {
                assert(client_request_failed(cli, id) == CLIENT_ERR);
            } else if (scenario == 8) {
                assert(client_cancel_request(cli, id) == CLIENT_OK);
            } else {
                assert(test_parse_response(cli, id, response, size) ==
                       (scenario == 0 ? CLIENT_PARSE_DONE : CLIENT_ERR));
            }
        }
        assert(host.result == (scenario == 0 || scenario == 9 ? CLIENT_PARSE_DONE : CLIENT_ERR));
        finish(cli, id);
    }
}

static void failed_starts(void) {
    struct Client* cli = setup(REQUEST_NEW_PERMISSIONS);
    HashT hashes[2] = {{{1}}, {{2}}};
    ContextID id;
    assert(permissions_update(cli, REQUEST_BLOB_PUT, hashes, 2, completed, &host, &id) == CLIENT_ERR);
    assert(permissions_update(cli, host.kind, hashes, 0, completed, &host, &id) == CLIENT_ERR);
    assert(permissions_update(cli, host.kind, hashes, UINT32_MAX, completed, &host, &id) == CLIENT_ERR);
    cli->logged_in = false;
    assert(permissions_update(cli, host.kind, hashes, 2, completed, &host, &id) == CLIENT_ERR);
    assert(!host.begins && !host.completions);
    destroy_client(cli);

    cli = setup(REQUEST_NEW_PERMISSIONS);
    memset(cli->keys.priv.b, 0, sizeof(cli->keys.priv.b));
    assert(permissions_update(cli, host.kind, hashes, 2, completed, &host, &id) == CLIENT_ERR);
    assert(!host.completions && !host.begins);
    destroy_client(cli);

    cli = setup(REQUEST_NEW_PERMISSIONS);
    uint32_t count = (cli->pool.buckets[BUFFER_BUCKETS - 1].buffer_size -
                      HASH_BATCH_REQUEST_BASE_SIZE) / HASH_SIZE;
    HashT* maximum = calloc(count, sizeof(HashT));
    assert(maximum);
    assert(permissions_update(cli, host.kind, maximum, count, completed, &host, &id) == CLIENT_OK);
    free(maximum);
    assert(client_cancel_request(cli, id) == CLIENT_OK);
    assert(host.result == CLIENT_ERR);
    finish(cli, id);

    for (int stage = 1; stage <= 3; stage++) {
        cli = setup(REQUEST_NEW_PERMISSIONS);
        host.reject_stage = stage;
        assert(permissions_update(cli, host.kind, hashes, 2, completed, &host, &id) == CLIENT_OK);
        client_poll(cli);
        assert(host.result == CLIENT_ERR);
        finish(cli, id);
    }
    cli = setup(REQUEST_NEW_PERMISSIONS);
    assert(permissions_update(cli, host.kind, hashes, 2, completed, &host, &id) == CLIENT_OK);
    assert(client_cancel_request(cli, id) == CLIENT_OK);
    assert(!host.begins && !host.writes && host.result == CLIENT_ERR);
    finish(cli, id);
}

int main(void) {
    response_cases(REQUEST_NEW_PERMISSIONS);
    response_cases(REQUEST_REVOKE_PERMISSIONS);
    failed_starts();
    return 0;
}
