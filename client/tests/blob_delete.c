/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "blob/blob_delete.h"
#include "client.h"
#include "response_test.h"
#include "sz_common/crypto.h"
#include "sz_common/requests/requests.h"

static const HashT label = {{9}};
static struct {
    Buffer* pending;
    size_t requests, completions;
    int result;
} host;

int request_begin(struct Client* cli, ContextID id) {
    (void)cli;
    (void)id;
    return CLIENT_OK;
}

int request_write(struct Client* cli, ContextID id, Buffer* buffer) {
    Request request;
    assert(!host.pending && buffer == &cli->net.send_buffers[id]);
    assert(buffer->size == BLOB_DELETE_REQUEST_SIZE);
    assert(parse_request(&request, buffer->b, buffer->size) == 0);
    assert(request.kind == REQUEST_BLOB_DELETE);
    assert(memcmp(&request.data.blob.owner, &cli->keys.pub, KEY_SIZE) == 0);
    assert(memcmp(&request.data.blob.label, &label, HASH_SIZE) == 0);
    assert(verify_blob_request_signature(&request));
    host.pending = buffer;
    return CLIENT_OK;
}

int request_end(struct Client* cli, ContextID id) {
    assert(host.pending == &cli->net.send_buffers[id]);
    host.requests++;
    return CLIENT_OK;
}

void request_abort(struct Client* cli, ContextID id) {
    (void)cli;
    (void)id;
    assert(0 && "The host stopped delivery before reporting the failure");
}

static void completed(struct Client* cli, ContextID id, int result, void* context) {
    assert(cli->net.states[id].state == CON_CLOSING && context == &host);
    host.completions++;
    host.result = result;
}

static void return_request_buffer(struct Client* cli) {
    client_return_buffer(cli, host.pending);
    host.pending = NULL;
}

int main(void) {
    struct Client* cli = init_client(0);
    assert(cli && new_keypair(&cli->keys) == 0);
    cli->logged_in = true;

    ContextID id, retry;
    HashT input = label;
    assert(blob_delete(cli, &input, completed, &host, &id) == CLIENT_OK);
    input.b[0] ^= 1;
    assert(!host.requests && !host.completions);
    client_poll(cli);
    assert(host.requests == 1 && !host.completions);

    // Lose the reply while the original request buffer is still held by the host.
    assert(client_request_failed(cli, id) == CLIENT_ERR);
    assert(host.completions == 1 && host.result == CLIENT_ERR);
    assert(blob_delete(cli, &label, completed, &host, &retry) == CLIENT_OK && retry != id);
    return_request_buffer(cli);
    client_poll(cli);
    assert(host.requests == 2 && host.completions == 1);

    uint8_t reply[BLOB_DELETE_RESPONSE_SIZE];
    assert(marshal_blob_delete_response(reply) == sizeof(reply));
    assert(test_parse_response(cli, retry, reply, 2) == CLIENT_OK);
    memset(reply, 0xff, 2); // The host can reclaim a response slice as soon as it returns.
    assert(test_parse_response(cli, retry, reply + 2, sizeof(reply) - 2) == CLIENT_PARSE_DONE);
    assert(host.completions == 2 && host.result == CLIENT_PARSE_DONE);
    return_request_buffer(cli);

    assert(blob_delete(cli, &label, completed, &host, &id) == CLIENT_OK);
    client_poll(cli);
    marshal_blob_delete_response(reply);
    reply[3] = REQUEST_BLOB_PUT;
    assert(test_parse_response(cli, id, reply, sizeof(reply)) == CLIENT_ERR);
    assert(host.completions == 3 && host.result == CLIENT_ERR);
    return_request_buffer(cli);
    destroy_client(cli);
    return 0;
}
