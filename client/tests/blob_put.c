/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "response_test.h"
#include "client.h"
#include "operations/blob_put.h"
#include "networking/context.h"
#include "sz_client/limits.h"
#include "sz_common/hash.h"
#include <sodium.h>
#include <assert.h>
#include <stdlib.h>
#include <string.h>

static const HashT label = {{9}};
static uint8_t source[2 * 64 * 1024 + 7];
static HashT source_hash;
static bool immediate_return, immediate_reply;
static int fail_stage, response;
static size_t begins, writes, endings, aborts;
static size_t completions;
static int completion_result;
static bool chain;
static ContextID next_upload;

static void completed(struct Client* cli, ContextID id, int result, void* context) {
    assert(context == &completions);
    assert(cli->net.states[id].state == CON_CLOSING);
    completions++;
    completion_result = result;

    if (chain) {
        chain = false;
        assert(result == CLIENT_PARSE_DONE);
        assert(blob_put(
            cli, &label, source, sizeof(source), &source_hash, &next_upload
        ) == CLIENT_OK);
        assert(next_upload != id); // The closing context is still reserved during its callback.
        blob_put_on_complete(cli, next_upload, completed, &completions);
    }
}

typedef struct HostUpload {
    Buffer* pending;
    Request request;
    Hasher hasher;
    size_t received;
    bool header;
} HostUpload;
static HostUpload host[MAX_CONNS];

int request_begin(struct Client* cli, ContextID id) {
    (void)cli;
    begins++;
    host[id].hasher = new_hasher();
    return fail_stage == 1 ? CLIENT_ERR : CLIENT_OK;
}

int request_write(struct Client* cli, ContextID id, Buffer* buffer) {
    HostUpload* upload = &host[id];
    assert(buffer == &cli->net.send_buffers[id] && !upload->pending);
    assert(cli->net.states[id].send_owner == BUFFER_TRANSPORT);
    writes++;
    if ((!upload->header && fail_stage == 2) || (upload->header && fail_stage == 3)) {
        return CLIENT_ERR;
    }

    if (!upload->header) {
        assert(parse_request(&upload->request, buffer->b, buffer->size) == 0);
        assert(upload->request.kind == REQUEST_BLOB_PUT);
        assert(verify_blob_request_signature(&upload->request));
        assert(upload->request.data.blob.ciphertext_size == sizeof(source));
        assert(hash_is_equal(&upload->request.data.blob.label, &label));
        assert(hash_is_equal(&upload->request.data.blob.ciphertext_hash, &source_hash));
        upload->header = true;
    } else {
        assert(buffer->size <= 64 * 1024);
        assert(buffer->size <= sizeof(source) - upload->received);
        assert(memcmp(buffer->b, source + upload->received, buffer->size) == 0);
        hash_update(&upload->hasher, buffer->b, buffer->size);
        upload->received += buffer->size;
    }
    if (immediate_return) {
        client_return_buffer(cli, buffer);
    } else {
        upload->pending = buffer;
    }
    return CLIENT_OK;
}

static int reply(struct Client* cli, ContextID id) {
    uint8_t bytes[BLOB_PUT_RESPONSE_SIZE];
    BlobPutStatus status = fail_stage == 5 ? BLOB_PUT_REJECTED : BLOB_PUT_STORED;
    assert(marshal_blob_put_response(bytes, status) == sizeof(bytes));
    if (fail_stage == 6) {
        bytes[3] = REQUEST_BLOB_GET;
    }
    return test_parse_response(cli, id, bytes, sizeof(bytes));
}

int request_end(struct Client* cli, ContextID id) {
    endings++;
    assert(cli->net.states[id].state == CON_RECEIVING);
    assert(host[id].received == sizeof(source));
    HashT hash = hash_finalize(&host[id].hasher);
    assert(hash_is_equal(&hash, &source_hash));
    if (fail_stage == 4) {
        return CLIENT_ERR;
    }
    if (immediate_reply) {
        response = reply(cli, id);
    }
    return CLIENT_OK; // Accepted end stays OK even when its synchronous reply is rejected.
}

void request_abort(struct Client* cli, ContextID id) {
    (void)cli;
    (void)id;
    aborts++;
}

static struct Client* setup(void) {
    memset(host, 0, sizeof(host));
    begins = writes = endings = aborts = 0;
    fail_stage = 0;
    immediate_return = immediate_reply = false;
    response = CLIENT_OK;
    completions = 0;
    completion_result = CLIENT_OK;
    chain = false;
    struct Client* cli = init_client(0);
    assert(cli);
    uint8_t seed[32] = {5};
    assert(crypto_sign_seed_keypair(cli->keys.pub.b, cli->keys.priv.b, seed) == 0);
    cli->logged_in = true;
    return cli;
}

static void return_pending(struct Client* cli, ContextID id) {
    Buffer* buffer = host[id].pending;
    host[id].pending = NULL;
    client_return_buffer(cli, buffer);
}

static void successful_upload(bool inline_callbacks) {
    struct Client* cli = setup();
    immediate_return = immediate_reply = inline_callbacks;
    ContextID id;
    assert(blob_put(cli, &label, source, sizeof(source), &source_hash, &id) == CLIENT_OK);
    blob_put_on_complete(cli, id, completed, &completions);
    assert(!begins && !writes); // Starting only queues; the host controls advancement.
    for (size_t step = 0; step < 4; step++) {
        client_poll(cli);
        assert(writes == step + 1);
        if (!inline_callbacks) {
            size_t before = writes;
            client_poll(cli); // Retained buffer blocks sending, even with repeated polling.
            assert(writes == before);
            if (step < 3) {
                return_pending(cli, id);
                assert(writes == before);
            }
        }
    }
    assert(begins == 1 && endings == 1 && !client_poll(cli));
    if (!inline_callbacks) {
        assert(cli->net.states[id].context); // Body sent, but storage has not been acknowledged.
        assert(reply(cli, id) == CLIENT_PARSE_DONE);
        assert(completions == 1 && completion_result == CLIENT_PARSE_DONE);
        assert(cli->net.states[id].state == CON_CLOSING);
        return_pending(cli, id);
    } else {
        assert(response == CLIENT_PARSE_DONE);
    }
    assert(cli->net.states[id].state == CON_DEAD && !cli->net.states[id].context);
    assert(!aborts);
    assert(completions == 1 && completion_result == CLIENT_PARSE_DONE);
    destroy_client(cli);
}

static void failed_uploads(void) {
    for (int stage = 1; stage <= 6; stage++) {
        struct Client* cli = setup();
        fail_stage = stage;
        immediate_return = immediate_reply = true;
        ContextID id;
        assert(blob_put(cli, &label, source, sizeof(source), &source_hash, &id) == CLIENT_OK);
        blob_put_on_complete(cli, id, completed, &completions);
        for (size_t step = 0; step < 4 && cli->net.states[id].state == CON_SENDING; step++) {
            client_poll(cli);
        }
        assert(!cli->net.states[id].context && !cli->net.send_head);
        assert(cli->net.states[id].state == CON_DEAD);
        assert(aborts == (stage > 1 && stage < 5 ? 1 : 0));
        if (stage >= 5) {
            assert(response == CLIENT_ERR);
        }
        assert(completions == 1 && completion_result == CLIENT_ERR);
        destroy_client(cli);
    }
}

static void cancelled_uploads(void) {
    for (size_t asynchronous_failure = 0; asynchronous_failure < 2; asynchronous_failure++) {
        struct Client* cli = setup();
        ContextID id;
        assert(blob_put(cli, &label, source, sizeof(source), &source_hash, &id) == CLIENT_OK);
        blob_put_on_complete(cli, id, completed, &completions);
        client_poll(cli);
        assert(host[id].pending);
        if (asynchronous_failure) {
            assert(client_request_failed(cli, id) == CLIENT_ERR);
        } else {
            assert(client_cancel_request(cli, id) == CLIENT_OK);
        }
        assert(cli->net.states[id].state == CON_CLOSING && !cli->net.states[id].context);
        assert(completions == 1 && completion_result == CLIENT_ERR);
        assert(!client_poll(cli) && writes == 1);
        return_pending(cli, id);
        assert(cli->net.states[id].state == CON_DEAD);
        assert(completions == 1); // Returning a retained transport buffer never notifies twice.
        destroy_client(cli);
    }
}

static void chained_uploads(void) {
    struct Client* cli = setup();
    immediate_return = immediate_reply = true;
    chain = true;
    ContextID id;
    assert(blob_put(cli, &label, source, sizeof(source), &source_hash, &id) == CLIENT_OK);
    blob_put_on_complete(cli, id, completed, &completions);
    for (size_t turns = 0; cli->net.send_head; turns++) {
        assert(turns < 16);
        client_poll(cli);
    }
    assert(completions == 2 && completion_result == CLIENT_PARSE_DONE);
    assert(begins == 2 && endings == 2);
    assert(cli->net.states[id].state == CON_DEAD);
    assert(cli->net.states[next_upload].state == CON_DEAD);
    destroy_client(cli);
}

static void concurrent_uploads(void) {
    struct Client* cli = setup();
    ContextID first, second;
    assert(blob_put(cli, &label, source, sizeof(source), &source_hash, &first) == CLIENT_OK);
    assert(blob_put(cli, &label, source, sizeof(source), &source_hash, &second) == CLIENT_OK);
    client_poll(cli);
    assert(host[first].pending && !host[second].header);
    client_poll(cli);
    assert(host[second].pending && writes == 2);
    client_poll(cli);
    client_poll(cli);
    assert(writes == 2);

    return_pending(cli, second);
    client_poll(cli); // First still waits; the second request gets its turn afterward.
    assert(writes == 2);
    client_poll(cli);
    assert(writes == 3 && host[second].received == 64 * 1024);
    assert(client_cancel_request(cli, first) == CLIENT_OK);
    assert(client_cancel_request(cli, second) == CLIENT_OK);
    return_pending(cli, first);
    return_pending(cli, second);
    assert(!client_poll(cli) && aborts == 2);
    destroy_client(cli);
}

static void input_validation(void) {
    struct Client* cli = setup();
    ContextID id = -1;
    cli->logged_in = false;
    assert(blob_put(cli, &label, source, sizeof(source), &source_hash, &id) == CLIENT_ERR);
    cli->logged_in = true;
    assert(blob_put(cli, &label, source, 0, &source_hash, &id) == CLIENT_ERR);
    assert(blob_put(cli, &label, source, SZ_PACKAGE_CIPHERTEXT_MAX + 1, &source_hash, &id) == CLIENT_ERR);
    assert(!begins && !cli->net.send_head && id == -1);
    assert(blob_put(cli, &label, source, sizeof(source), &source_hash, &id) == CLIENT_OK);
    assert(client_cancel_request(cli, id) == CLIENT_OK);
    assert(!client_poll(cli) && !begins && !aborts);
    destroy_client(cli);
}

int main(void) {
    for (size_t i = 0; i < sizeof(source); i++) {
        source[i] = (uint8_t)i;
    }
    Hasher hasher = new_hasher();
    hash_update(&hasher, source, sizeof(source));
    source_hash = hash_finalize(&hasher);
    successful_upload(false);
    successful_upload(true);
    failed_uploads();
    cancelled_uploads();
    concurrent_uploads();
    input_validation();
    chained_uploads();
    return 0;
}
