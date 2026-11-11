/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "response_test.h"
#include "client.h"
#include "package/node_package_fetch.h"
#include "networking/context.h"
#include "networking/dispatch.h"
#include "sz_common/crypto.h"
#include <stdlib.h>

static struct {
    Buffer* held[MAX_CONNS];
    uint8_t request[PACKAGE_FETCH_REQUEST_MAX_SIZE];
    size_t request_size, begins, writes, callbacks, events, aborts;
    uint8_t response[PACKAGE_FETCH_RESPONSE_MAX_SIZE + 1];
    size_t response_size;
    uint32_t indices[2 * PACKAGE_FETCH_MAX_COUNT];
    PackageFetchItemStatus statuses[2 * PACKAGE_FETCH_MAX_COUNT];
    int result, delivery, reject_stage;
    size_t cancel_at;
    bool synchronous, return_in_write, return_on_abort, destroy_on_ready, retry_on_ready, free_on_ready;
} host;

static int deliver(struct Client* cli, ContextID id, const uint8_t* bytes, size_t size, size_t fragment) {
    for (size_t offset = 0; offset < size;) {
        uint8_t slice[PACKAGE_FETCH_RESPONSE_MAX_SIZE + 1];
        size_t take = size - offset;
        if (take > fragment) {
            take = fragment;
        }
        assert(take <= sizeof(slice));
        memcpy(slice, bytes + offset, take);
        int result = test_parse_response(cli, id, slice, take);
        memset(slice, 0xdd, sizeof(slice));
        offset += take;
        if (result != CLIENT_OK) {
            return result;
        }
    }
    return CLIENT_OK;
}

static void return_buffer(struct Client* cli, ContextID id) {
    if (host.held[id]) {
        Buffer* buffer = host.held[id];
        host.held[id] = NULL;
        client_return_buffer(cli, buffer);
    }
}

int request_begin(struct Client* cli, ContextID id) {
    (void)cli;
    assert(!host.held[id]);
    host.begins++;
    return host.reject_stage == 1 ? CLIENT_ERR : CLIENT_OK;
}

int request_write(struct Client* cli, ContextID id, Buffer* buffer) {
    assert(!host.held[id] && buffer == &cli->net.send_buffers[id]);
    assert(cli->net.states[id].handler_id == HANDLER_ID_NODE_PACKAGE_FETCH);
    host.writes++;
    if (host.reject_stage == 2) {
        return CLIENT_ERR;
    }
    HashT references[PACKAGE_FETCH_MAX_COUNT];
    Request request = {.data.hash_batch = {.hashes = references, .capacity = PACKAGE_FETCH_MAX_COUNT}};
    assert(parse_request(&request, buffer->b, buffer->size) == 0);
    assert(request.kind == REQUEST_FETCH_PACKAGES && valid_hash_batch_request(&request));
    assert(memcmp(request.data.hash_batch.owner.b, cli->keys.pub.b, KEY_SIZE) == 0);
    NodePackageFetch* fetch = cli->net.states[id].context;
    assert(request.data.hash_batch.count == fetch->count && buffer->b != fetch->batch.b);
    assert(buffer->size == fetch->batch.size && memcmp(buffer->b, fetch->batch.b, buffer->size) == 0);
    for (uint32_t i = 0; i < fetch->count; i++) {
        assert(references[i].b[0] == (i == 2 ? 1 : i + 1));
    }
    host.request_size = buffer->size;
    memcpy(host.request, buffer->b, buffer->size);
    host.held[id] = buffer;
    if (host.return_in_write) {
        return_buffer(cli, id);
    }
    return CLIENT_OK;
}

int request_end(struct Client* cli, ContextID id) {
    if (host.reject_stage == 3) {
        return CLIENT_ERR;
    }
    if (host.synchronous) {
        host.delivery = deliver(cli, id, host.response, host.response_size, 7);
    }
    return CLIENT_OK;
}

void request_abort(struct Client* cli, ContextID id) {
    host.aborts++;
    if (host.return_on_abort) {
        return_buffer(cli, id);
    }
}

static void item_ready(
    struct Client* cli, NodePackageFetch* fetch, uint32_t index,
    PackageFetchItemStatus status, void* context
) {
    assert(context == &host && fetch->request && fetch->initial_received && fetch->in_item_callback);
    assert(cli->net.states[fetch->request].context == fetch);
    assert(fetch->response.items[index] == status);
    assert(host.events < 2 * PACKAGE_FETCH_MAX_COUNT);
    host.indices[host.events] = index;
    host.statuses[host.events++] = status;
    if (host.cancel_at == host.events) {
        assert(client_cancel_request(cli, fetch->request) == CLIENT_OK);
        assert(!host.callbacks && fetch->request); // Final cleanup waits until this callback returns.
        assert(cli->net.states[fetch->request].state == CON_CLOSING);
    }
}

static void completed(struct Client* cli, NodePackageFetch* fetch, int result, void* context) {
    assert(context == &host && !fetch->request && !fetch->in_item_callback);
    host.callbacks++;
    host.result = result;
    if (host.retry_on_ready) {
        host.retry_on_ready = false;
        assert(node_packages_fetch_retry(cli, fetch) == CLIENT_OK);
    } else if (host.destroy_on_ready) {
        node_packages_fetch_destroy(cli, fetch);
        if (host.free_on_ready) {
            free(fetch);
        }
    }
}

static struct Client* setup(void) {
    memset(&host, 0, sizeof(host));
    struct Client* cli = init_client(0);
    assert(cli && new_keypair(&cli->keys) == 0);
    cli->logged_in = true;
    return cli;
}

static ContextID start(struct Client* cli, NodePackageFetch* fetch, uint32_t count, bool notify) {
    HashT references[PACKAGE_FETCH_MAX_COUNT];
    for (uint32_t i = 0; i < count; i++) {
        references[i] = (HashT){{(uint8_t)(i == 2 ? 1 : i + 1)}};
    }
    assert(node_packages_fetch(cli, fetch, references, count,
                               notify ? item_ready : NULL, completed, &host) == CLIENT_OK);
    memset(references, 0xdd, sizeof(references)); // Caller storage does not survive until the first poll.
    assert(fetch->request && !host.begins);
    return fetch->request;
}

static size_t build_response(uint32_t count, bool mixed, bool all_stored) {
    PackageFetchResponse response = {.status = PACKAGE_FETCH_BATCH_ACCEPTED, .count = count};
    for (uint32_t i = 0; i < count; i++) {
        response.items[i] = all_stored ? PACKAGE_FETCH_STORED : PACKAGE_FETCH_PENDING;
    }
    if (mixed) {
        assert(count >= 4);
        response.items[0] = PACKAGE_FETCH_STORED;
        response.items[1] = PACKAGE_FETCH_DENIED;
    }
    size_t initial = marshal_package_fetch_initial(host.response, &response);
    host.response_size = initial;
    for (uint32_t i = count; i > 0; i--) {
        uint16_t index = (uint16_t)(i - 1);
        if (response.items[index] == PACKAGE_FETCH_PENDING) {
            PackageFetchCompletion completion = {.index = index,
                .status = mixed && index == 2 ? PACKAGE_FETCH_FAILED : PACKAGE_FETCH_STORED};
            host.response_size += marshal_package_fetch_completion(
                host.response + host.response_size, &completion
            );
        }
    }
    return initial;
}

static void teardown(struct Client* cli, NodePackageFetch* fetch) {
    if (fetch) {
        node_packages_fetch_destroy(cli, fetch);
    }
    for (ContextID id = 1; id < MAX_CONNS; id++) {
        return_buffer(cli, id);
        assert(cli->net.states[id].state == CON_DEAD);
    }
    for (size_t i = 0; i < BUFFER_BUCKETS; i++) {
        assert(cli->pool.buckets[i].available == cli->pool.buckets[i].capacity);
    }
    destroy_client(cli);
}

static void streamed_results(void) {
    const uint32_t counts[] = {1, 4, PACKAGE_FETCH_MAX_COUNT};
    const size_t fragments[] = {1, 2, 7, PACKAGE_FETCH_RESPONSE_MAX_SIZE};
    for (size_t c = 0; c < sizeof(counts) / sizeof(counts[0]); c++) {
        for (size_t f = 0; f < sizeof(fragments) / sizeof(fragments[0]); f++) {
            struct Client* cli = setup();
            NodePackageFetch fetch = {0};
            uint32_t count = counts[c];
            bool mixed = count == 4;
            size_t initial = build_response(count, mixed, false);
            ContextID id = start(cli, &fetch, count, true);
            assert(node_packages_fetch(cli, &fetch, NULL, 0, NULL, completed, &host) == CLIENT_ERR);
            client_poll(cli);
            assert(deliver(cli, id, host.response, initial, fragments[f]) == CLIENT_OK);
            assert(fetch.request == id && fetch.initial_received && host.events == count && !host.callbacks);
            assert(fetch.pending == count - (mixed ? 2 : 0));
            for (uint32_t i = 0; i < count; i++) {
                assert(host.indices[i] == i && host.statuses[i] == fetch.response.items[i]);
            }
            for (size_t i = 0; i < 5; i++) {
                client_poll(cli); // Waiting for completions generates no further outgoing requests.
            }
            assert(host.begins == 1 && host.writes == 1);
            assert(deliver(cli, id, host.response + initial,
                           host.response_size - initial, fragments[f]) == CLIENT_PARSE_DONE);
            assert(host.callbacks == 1 && host.result == CLIENT_PARSE_DONE && !fetch.request && !fetch.pending);
            assert(host.events == count + count - (mixed ? 2 : 0));
            assert((fetch.batch.b != NULL) == mixed); // Mixed results retain exact bytes for an explicit retry.
            assert(host.held[id] && memcmp(host.held[id]->b, host.request, host.request_size) == 0);
            for (uint32_t i = 0; i < count; i++) {
                PackageFetchItemStatus expected = mixed && i == 1 ? PACKAGE_FETCH_DENIED
                    : mixed && i == 2 ? PACKAGE_FETCH_FAILED : PACKAGE_FETCH_STORED;
                assert(fetch.response.items[i] == expected);
            }
            if (!mixed) {
                assert(node_packages_fetch_retry(cli, &fetch) == CLIENT_ERR);
            }
            teardown(cli, &fetch);
        }
    }
}

static void synchronous_and_no_item_callback(void) {
    for (int scenario = 0; scenario < 3; scenario++) {
        struct Client* cli = setup();
        NodePackageFetch fetch = {0};
        build_response(4, false, scenario == 2);
        host.synchronous = true;
        host.return_in_write = scenario == 1;
        host.destroy_on_ready = true;
        ContextID id = start(cli, &fetch, 4, scenario != 2);
        client_poll(cli);
        assert(host.delivery == CLIENT_PARSE_DONE && host.callbacks == 1 && host.result == CLIENT_PARSE_DONE);
        assert(!fetch.ready && !fetch.batch.b && host.begins == 1);
        assert(host.events == (size_t)(scenario == 2 ? 0 : 8));
        return_buffer(cli, id);
        teardown(cli, &fetch);
    }
}

static void interrupted_prefixes_and_retry(void) {
    for (size_t length = 0; length < 26; length++) {
        struct Client* cli = setup();
        NodePackageFetch fetch = {0};
        build_response(4, true, false);
        assert(host.response_size == 26);
        ContextID old = start(cli, &fetch, 4, true);
        client_poll(cli);
        assert(deliver(cli, old, host.response, length, 1) == CLIENT_OK);
        assert(client_request_failed(cli, old) == CLIENT_ERR); // Includes EOF inside a frame or with pending items.
        assert(host.callbacks == 1 && host.result == CLIENT_ERR && fetch.batch.b && !fetch.request);
        assert(fetch.initial_received == (length >= PACKAGE_FETCH_INITIAL_HEADER_SIZE + 2 * 4));
        uint8_t saved[PACKAGE_FETCH_REQUEST_MAX_SIZE];
        memcpy(saved, host.request, host.request_size);
        size_t saved_size = host.request_size;
        assert(node_packages_fetch_retry(cli, &fetch) == CLIENT_OK);
        assert(fetch.request != old && !fetch.initial_received && !fetch.response.count);
        ContextID id = fetch.request;
        client_poll(cli);
        assert(host.request_size == saved_size && memcmp(saved, host.request, saved_size) == 0);
        build_response(4, false, true);
        assert(deliver(cli, id, host.response, host.response_size, 3) == CLIENT_PARSE_DONE);
        assert(host.callbacks == 2 && host.result == CLIENT_PARSE_DONE && !fetch.batch.b);
        teardown(cli, &fetch);
    }
}

static void malformed_responses(void) {
    for (int scenario = 0; scenario < 10; scenario++) {
        struct Client* cli = setup();
        NodePackageFetch fetch = {0};
        size_t initial = build_response(4, true, false);
        if (scenario == 0) {
            host.response[1] = 99;
        } else if (scenario == 1) {
            host.response[3] = REQUEST_QUEUE_VOUCHERS;
        } else if (scenario == 2) {
            host.response[9] = 3; // Initial count must match our request.
        } else if (scenario == 3) {
            host.response[11] = PACKAGE_FETCH_FAILED; // FAILED is not an initial status.
        } else if (scenario == 4) {
            host.response[5] = 99;
        } else if (scenario == 5) {
            host.response[initial + 1] = 4; // Completion index outside this batch.
        } else if (scenario == 6) {
            host.response[initial + 1] = 0; // Initially STORED is already terminal.
        } else if (scenario == 7) {
            host.response[initial + 3] = PACKAGE_FETCH_PENDING;
        } else if (scenario == 8) {
            memcpy(host.response + initial + PACKAGE_FETCH_COMPLETION_SIZE,
                   host.response + initial, PACKAGE_FETCH_COMPLETION_SIZE); // Repeated completion.
        } else {
            host.response[host.response_size++] = 0; // No bytes may follow the final completion.
        }
        ContextID id = start(cli, &fetch, 4, true);
        client_poll(cli);
        assert(deliver(cli, id, host.response, host.response_size, host.response_size) == CLIENT_ERR);
        assert(host.callbacks == 1 && host.result == CLIENT_ERR && fetch.batch.b);
        teardown(cli, &fetch);
    }
}

static void batch_denial_and_mixed_retry(void) {
    for (int mixed = 0; mixed < 2; mixed++) {
        struct Client* cli = setup();
        NodePackageFetch fetch = {0};
        ContextID old = start(cli, &fetch, 4, true);
        client_poll(cli);
        if (mixed) {
            build_response(4, true, false);
        } else {
            PackageFetchResponse denial = {.status = PACKAGE_FETCH_BATCH_DENIED};
            host.response_size = marshal_package_fetch_initial(host.response, &denial);
        }
        host.retry_on_ready = true;
        int expected = mixed ? CLIENT_PARSE_DONE : CLIENT_DENIED;
        assert(deliver(cli, old, host.response, host.response_size, 1) == expected);
        assert(host.callbacks == 1 && host.result == expected && fetch.request && fetch.request != old);
        if (!mixed) {
            assert(!host.events);
        }
        uint8_t saved[PACKAGE_FETCH_REQUEST_MAX_SIZE];
        size_t size = host.request_size;
        memcpy(saved, host.request, size);
        ContextID id = fetch.request;
        client_poll(cli);
        assert(size == host.request_size && memcmp(saved, host.request, size) == 0);
        build_response(4, false, true);
        assert(deliver(cli, id, host.response, host.response_size, 1) == CLIENT_PARSE_DONE);
        assert(host.callbacks == 2 && !fetch.batch.b);
        teardown(cli, &fetch);
    }
}

static void cancellation_inside_item_callback(bool after_initial, bool return_on_abort) {
    struct Client* cli = setup();
    NodePackageFetch* fetch = calloc(1, sizeof(*fetch));
    assert(fetch);
    build_response(1, false, false);
    host.cancel_at = after_initial ? 2 : 1;
    host.return_on_abort = return_on_abort;
    host.destroy_on_ready = host.free_on_ready = true;
    ContextID id = start(cli, fetch, 1, true);
    client_poll(cli);
    assert(deliver(cli, id, host.response, host.response_size, 1) == CLIENT_ERR);
    assert(host.callbacks == 1 && host.result == CLIENT_ERR && host.events == host.cancel_at);
    assert(host.aborts == 1);
    teardown(cli, NULL); // The final callback destroyed and freed the operation while its parser unwound.
}

static void setup_and_send_failures(void) {
    for (int stage = 0; stage < 4; stage++) {
        struct Client* cli = setup();
        NodePackageFetch fetch = {0};
        ContextID id = start(cli, &fetch, 1, true);
        if (!stage) {
            assert(client_cancel_request(cli, id) == CLIENT_OK);
        } else {
            host.reject_stage = stage;
            client_poll(cli);
        }
        assert(host.callbacks == 1 && host.result == CLIENT_ERR && fetch.batch.b);
        host.reject_stage = 0;
        assert(node_packages_fetch_retry(cli, &fetch) == CLIENT_OK);
        id = fetch.request;
        client_poll(cli);
        build_response(1, false, true);
        assert(deliver(cli, id, host.response, host.response_size, 1) == CLIENT_PARSE_DONE);
        teardown(cli, &fetch);
    }

    struct Client* cli = setup();
    NodePackageFetch fetch = {0};
    HashT hash = {{1}};
    assert(node_packages_fetch(cli, &fetch, &hash, 0, NULL, completed, &host) == CLIENT_ERR);
    assert(node_packages_fetch(cli, &fetch, &hash, 65, NULL, completed, &host) == CLIENT_ERR);
    assert(node_packages_fetch(cli, &fetch, NULL, 1, NULL, completed, &host) == CLIENT_ERR);
    assert(node_packages_fetch(cli, &fetch, &hash, 1, NULL, NULL, &host) == CLIENT_ERR);
    cli->logged_in = false;
    assert(node_packages_fetch(cli, &fetch, &hash, 1, NULL, completed, &host) == CLIENT_ERR);
    cli->logged_in = true;
    ContextID free_head = cli->net.free_head;
    cli->net.free_head = INT16_MAX;
    assert(node_packages_fetch(cli, &fetch, &hash, 1, NULL, completed, &host) == CLIENT_CONN_BUSY);
    cli->net.free_head = free_head;
    assert(!fetch.ready && !fetch.batch.b && !host.callbacks && !host.begins);
    teardown(cli, &fetch);
}

static void pool_failures(void) {
    for (int send_failure = 0; send_failure < 2; send_failure++) {
        struct Client* cli = setup();
        NodePackageFetch fetch = {0};
        if (send_failure) {
            start(cli, &fetch, 1, true);
        }
        void* lists[BUFFER_BUCKETS];
        for (size_t i = 0; i < BUFFER_BUCKETS; i++) {
            lists[i] = cli->pool.buckets[i].free_list;
            cli->pool.buckets[i].free_list = NULL;
        }
        if (send_failure) {
            client_poll(cli);
            assert(host.callbacks == 1 && host.result == CLIENT_ERR && fetch.batch.b);
        } else {
            HashT hash = {{1}};
            assert(node_packages_fetch(cli, &fetch, &hash, 1, NULL, completed, &host) == CLIENT_ERR);
            assert(!fetch.batch.b && !host.callbacks);
        }
        for (size_t i = 0; i < BUFFER_BUCKETS; i++) {
            cli->pool.buckets[i].free_list = lists[i];
        }
        teardown(cli, &fetch);
    }
}

int main(void) {
    streamed_results();
    synchronous_and_no_item_callback();
    interrupted_prefixes_and_retry();
    malformed_responses();
    batch_denial_and_mixed_retry();
    cancellation_inside_item_callback(false, false);
    cancellation_inside_item_callback(false, true);
    cancellation_inside_item_callback(true, false);
    cancellation_inside_item_callback(true, true);
    setup_and_send_failures();
    pool_failures();
    return 0;
}
