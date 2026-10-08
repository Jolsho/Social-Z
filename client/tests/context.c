/*
 * Copyright (c) 2026 Jolsho
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#undef calloc
#include "response_test.h"
#include "client.h"
#include "networker_setup.h"
#include "networking/context.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>

static int calloc_calls, fail_calloc_at;

void* context_test_calloc(size_t count, size_t size)
{
    return ++calloc_calls == fail_calloc_at ? NULL : calloc(count, size);
}

static void test_invalid_contexts(void)
{
    const ContextID invalid[] = {-1, 0, MAX_CONNS, MAX_CONNS + 1, INT16_MAX};
    for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); i++) {
        ContextID id = invalid[i];
        assert(!valid_id(id));
        /* No Client memory is needed when the ID is rejected first. */
        assert(context_release_recv_buffer(NULL, id) == CLIENT_INVALID_ID);
        assert(context_release_send_buffer(NULL, id) == CLIENT_INVALID_ID);
        assert(test_networker_parse_response(NULL, id, NULL, 0) == CLIENT_INVALID_ID);
    }
    assert(valid_id(1));
    assert(valid_id(MAX_CONNS - 1));
}

static void test_buffer_release(void)
{
    struct Client cli = {0};
    cli.net.pool = &cli.pool;
    Buffer receive[MAX_CONNS] = {0};
    Buffer send[MAX_CONNS] = {0};
    cli.net.recv_buffers = receive;
    cli.net.send_buffers = send;
    assert(buffer_pool_init(&cli.pool, 256, 2, 4096, 1, 65536, 1) == 0);

    const ContextID ids[] = {1, MAX_CONNS - 1};
    for (size_t i = 0; i < sizeof(ids) / sizeof(ids[0]); i++) {
        ContextID id = ids[i];
        size_t recv_cap = 256, send_cap = 256;
        receive[id].b = buffer_pool_pop(&cli.pool, &recv_cap);
        send[id].b = buffer_pool_pop(&cli.pool, &send_cap);
        assert(receive[id].b && send[id].b);
        receive[id].cap = (uint32_t)recv_cap;
        send[id].cap = (uint32_t)send_cap;
        receive[id].size = send[id].size = 8;
        assert(cli.pool.buckets[0].available == 0);

        const BufferOwner owners[] = {BUFFER_TRANSPORT, BUFFER_FILESYSTEM};
        for (size_t i = 0; i < sizeof(owners) / sizeof(owners[0]); i++) {
            cli.net.states[id].send_owner = owners[i];
            assert(context_release_send_buffer(&cli.net, id) == CLIENT_CONN_BUSY);
            assert(send[id].b && cli.pool.buckets[0].available == 0);
        }
        cli.net.states[id].send_owner = BUFFER_CLIENT;

        assert(context_release_recv_buffer(&cli.net, id) == CLIENT_OK);
        assert(context_release_send_buffer(&cli.net, id) == CLIENT_OK);
        assert(!receive[id].b && !receive[id].cap && !receive[id].size);
        assert(!send[id].b && !send[id].cap && !send[id].size);
        assert(cli.pool.buckets[0].available == 2);
        assert(context_release_recv_buffer(&cli.net, id) == CLIENT_OK);
        assert(context_release_send_buffer(&cli.net, id) == CLIENT_OK);
        assert(cli.pool.buckets[0].available == 2);
    }
    buffer_pool_destroy(&cli.pool);
}

static void test_exhaustion_and_reuse(void)
{
    struct Client cli = {0};
    cli.net.pool = &cli.pool;
    memset(&cli.net, 0xa5, sizeof(cli.net));
    assert(init_test_networker(&cli) == CLIENT_OK);
    for (ContextID id = 1; id < MAX_CONNS; id++) {
        assert(networker_new_context(&cli.net) == id);
        assert(cli.net.states[id].state == CON_IDLE);
    }
    assert(networker_new_context(&cli.net) == -1);
    networker_close_context(&cli.net, MAX_CONNS - 1);
    networker_close_context(&cli.net, MAX_CONNS - 1);
    assert(networker_new_context(&cli.net) == MAX_CONNS - 1);
    assert(networker_new_context(&cli.net) == -1);
    destroy_networker(&cli.net);
    destroy_networker(&cli.net);
    assert(networker_new_context(&cli.net) == -1);
    assert(!cli.net.recv_buffers && !cli.net.send_buffers);
}

static void test_setup_failures_and_dispatch(void)
{
    struct Client cli = {0};
    cli.net.pool = &cli.pool;
    assert(init_networker(NULL) == CLIENT_ERR);
    assert(networker_new_context(NULL) == -1);
    for (int failed = 1; failed <= 2; failed++) {
        calloc_calls = 0;
        fail_calloc_at = failed;
        assert(init_test_networker(&cli) == CLIENT_ERR);
        assert(!cli.net.recv_buffers && !cli.net.send_buffers);
        assert(networker_new_context(&cli.net) == -1);
        destroy_networker(&cli.net);
    }
    fail_calloc_at = 0;
    assert(init_test_networker(&cli) == CLIENT_OK);
    assert(test_networker_parse_response(NULL, 1, NULL, 0) == CLIENT_ERR);
    assert(networker_new_context(&cli.net) == 1);
    assert(test_networker_parse_response(&cli.net, 1, NULL, 0) == CLIENT_ERR);
    const HandlerEntry empty[] = {{0}};
    cli.net.handlers = empty;
    cli.net.handlers_count = 1;
    assert(test_networker_parse_response(&cli.net, 1, NULL, 0) == CLIENT_ERR);
    destroy_networker(&cli.net);
}

static void test_shutdown_returns_buffers(void)
{
    struct Client cli = {0};
    cli.net.pool = &cli.pool;
    assert(init_test_networker(&cli) == CLIENT_OK);
    assert(buffer_pool_init(&cli.pool, 256, 2, 4096, 1, 65536, 1) == 0);
    ContextID id = networker_new_context(&cli.net);
    size_t capacity = 256;
    cli.net.recv_buffers[id].b = buffer_pool_pop(&cli.pool, &capacity);
    cli.net.recv_buffers[id].cap = capacity;
    cli.net.send_buffers[id].b = buffer_pool_pop(&cli.pool, &capacity);
    cli.net.send_buffers[id].cap = capacity;
    assert(cli.pool.buckets[0].available == 0);
    destroy_networker(&cli.net);
    assert(cli.pool.buckets[0].available == 2);
    buffer_pool_destroy(&cli.pool);
}

typedef struct TestOperation {
    size_t replies;
    size_t cleanups;
} TestOperation;

static CleanupResult cleanup_operation(struct Client* cli, ContextID id) {
    TestOperation* operation = cli->net.states[id].context;
    assert(operation);
    operation->cleanups++;
    return CLEANUP_DONE;
}

static int parse_operation(struct Client* cli, ContextID id, uint8_t* bytes, uint64_t size, uint64_t* consumed) {
    *consumed = size;
    (void)bytes;
    TestOperation* operation = cli->net.states[id].context;
    assert(operation);
    operation->replies++;
    if (size) {
        networker_close_context(&cli->net, id);
        return CLIENT_PARSE_DONE;
    }
    return CLIENT_OK;
}

static void test_operation_cleanup(void) {
    struct Client cli = {0};
    cli.net.pool = &cli.pool;
    assert(init_test_networker(&cli) == CLIENT_OK);
    assert(buffer_pool_init(&cli.pool, 256, 1, 4096, 1, 65536, 1) == 0);
    const HandlerEntry handlers[] = {{0}, {parse_operation, cleanup_operation}};
    cli.net.handlers = handlers;
    cli.net.handlers_count = 2;

    TestOperation operation = {0};
    ContextID id = networker_new_context(&cli.net);
    cli.net.states[id].handler_id = 1;
    cli.net.states[id].context = &operation;
    assert(test_networker_parse_response(&cli.net, id, NULL, 0) == CLIENT_OK);
    networker_close_context(&cli.net, id);
    networker_close_context(&cli.net, id);
    assert(operation.replies == 1 && operation.cleanups == 1);
    assert(!cli.net.states[id].context);

    // Completion cleans operation state immediately, while the host still owns the send buffer.
    id = networker_new_context(&cli.net);
    cli.net.states[id].handler_id = 1;
    cli.net.states[id].context = &operation;
    size_t capacity = 256;
    Buffer* buffer = &cli.net.send_buffers[id];
    buffer->b = buffer_pool_pop(&cli.pool, &capacity);
    assert(buffer->b);
    buffer->cap = capacity;
    cli.net.states[id].send_owner = BUFFER_TRANSPORT;
    assert(test_networker_parse_response(&cli.net, id, NULL, 1) == CLIENT_PARSE_DONE);
    assert(operation.replies == 2 && operation.cleanups == 2);
    assert(!cli.net.states[id].context && cli.net.states[id].state == CON_CLOSING);
    assert(cli.pool.buckets[0].available == 0);
    networker_close_context(&cli.net, id);
    networker_return_buffer(&cli.net, buffer);
    assert(operation.cleanups == 2 && cli.pool.buckets[0].available == 1);

    // Shutdown follows the same registered cleanup path.
    id = networker_new_context(&cli.net);
    cli.net.states[id].handler_id = 1;
    cli.net.states[id].context = &operation;
    destroy_networker(&cli.net);
    assert(operation.cleanups == 3);
    buffer_pool_destroy(&cli.pool);
}

static size_t pauses, resumes, response_aborts;
static ContextID paused_context;

void response_pause(struct Client* cli, ContextID id) {
    assert(cli->net.states[id].response_paused);
    paused_context = id;
    pauses++;
}

void response_resume(struct Client* cli, ContextID id) {
    assert(!cli->net.states[id].response_paused);
    assert(paused_context == id);
    paused_context = 0;
    resumes++;
    // The host schedules delivery after this hook returns.
}

typedef struct ResponseProgress {
    size_t accepted;
    size_t capacity;
} ResponseProgress;

static int parse_partial(
    struct Client* cli, ContextID id, uint8_t* bytes, uint64_t size, uint64_t* consumed
) {
    ResponseProgress* progress = cli->net.states[id].context;
    *consumed = size < progress->capacity ? size : progress->capacity;
    for (uint64_t i = 0; i < *consumed; i++) {
        assert(bytes[i] == progress->accepted + i);
    }
    progress->accepted += *consumed;
    progress->capacity -= *consumed;

    if (!progress->capacity) {
        networker_pause_response(&cli->net, id);
    }
    return CLIENT_OK;
}

static void test_response_flow(void) {
    struct Client cli = {0};
    assert(init_test_networker(&cli) == CLIENT_OK);
    const HandlerEntry handlers[] = {{.parse_response = parse_partial}};
    cli.net.handlers = handlers;
    cli.net.handlers_count = 1;
    ResponseProgress first = {.capacity = 2}, second = {.capacity = 8};
    ContextID a = networker_new_context(&cli.net);
    ContextID b = networker_new_context(&cli.net);
    cli.net.states[a].context = &first;
    cli.net.states[b].context = &second;
    cli.net.states[a].request_started = true;
    uint8_t bytes[] = {0, 1, 2, 3, 4};
    uint64_t consumed = 99;

    assert(networker_parse_response(&cli.net, a, bytes, 5, &consumed) == CLIENT_OK);
    assert(consumed == 2 && first.accepted == 2 && pauses == 1);
    assert(paused_context == a);
    networker_pause_response(&cli.net, a);
    assert(pauses == 1); // Duplicate pause does not notify the host twice.

    // The same remainder must stay with the host while paused; another context can progress.
    assert(networker_parse_response(&cli.net, a, bytes + 2, 3, &consumed) == CLIENT_OK);
    assert(consumed == 0 && first.accepted == 2);
    assert(networker_parse_response(&cli.net, b, bytes, 5, &consumed) == CLIENT_OK);
    assert(consumed == 5 && second.accepted == 5 && !cli.net.states[b].response_paused);

    first.capacity = 3;
    networker_resume_response(&cli.net, a);
    networker_resume_response(&cli.net, a);
    assert(resumes == 1 && first.accepted == 2);
    assert(networker_parse_response(&cli.net, a, bytes + 2, 3, &consumed) == CLIENT_OK);
    assert(consumed == 3 && first.accepted == 5 && pauses == 2);
    // Full consumption may also pause: the next slice must wait for capacity.
    assert(cli.net.states[a].response_paused);

    assert(networker_cancel_request(&cli.net, a) == CLIENT_OK);
    assert(response_aborts == 1 && !paused_context);
    networker_resume_response(&cli.net, a);
    assert(resumes == 1); // A late completion cannot resume a canceled context.
    assert(networker_parse_response(&cli.net, a, bytes, 5, &consumed) == CLIENT_ERR);
    assert(consumed == 0);

    ContextID reused = networker_new_context(&cli.net);
    assert(reused == a && !cli.net.states[reused].response_paused);
    assert(networker_parse_response(&cli.net, b, bytes, 5, NULL) == CLIENT_ERR);
    consumed = 99;
    assert(networker_parse_response(NULL, b, bytes, 5, &consumed) == CLIENT_ERR);
    assert(consumed == 0);

    // Transport failure while paused stops delivery without asking the host to resume.
    second.capacity = 1;
    uint8_t next = 5;
    assert(networker_parse_response(&cli.net, b, &next, 1, &consumed) == CLIENT_OK);
    assert(consumed == 1 && cli.net.states[b].response_paused);
    paused_context = 0; // The host stopped delivery and discarded input before reporting failure.
    assert(networker_request_failed(&cli.net, b) == CLIENT_ERR);
    networker_resume_response(&cli.net, b);
    assert(resumes == 1 && response_aborts == 1);
    assert(cli.net.states[b].state == CON_DEAD);
    destroy_networker(&cli.net);
}

static CleanupResult wait_cleanup(struct Client* cli, ContextID id) {
    TestOperation* operation = cli->net.states[id].context;
    operation->cleanups++;
    return CLEANUP_WAIT;
}

static void test_delayed_cleanup(void) {
    for (int return_first = 0; return_first < 2; return_first++) {
        struct Client cli = {0};
        assert(init_test_networker(&cli) == CLIENT_OK);
        assert(buffer_pool_init(&cli.pool, 256, 1, 4096, 1, 65536, 1) == 0);
        const HandlerEntry handlers[] = {{0}, {parse_operation, wait_cleanup}};
        cli.net.handlers = handlers;
        cli.net.handlers_count = 2;
        TestOperation operation = {0};
        ContextID id = networker_new_context(&cli.net);
        cli.net.states[id].handler_id = 1;
        cli.net.states[id].context = &operation;
        Buffer* buffer = &cli.net.send_buffers[id];
        assert(buffer_ensure_min_cap(&cli.pool, buffer, 1) == CLIENT_OK);
        cli.net.states[id].send_owner = BUFFER_TRANSPORT;

        networker_close_context(&cli.net, id);
        networker_close_context(&cli.net, id);
        assert(operation.cleanups == 1 && cli.net.states[id].context == &operation);
        assert(cli.net.states[id].state == CON_CLOSING);
        uint64_t consumed = 99;
        assert(networker_parse_response(&cli.net, id, NULL, 1, &consumed) == CLIENT_ERR);
        assert(consumed == 0 && operation.replies == 0);
        assert(networker_cancel_request(&cli.net, id) == CLIENT_ERR);

        if (return_first) {
            networker_return_buffer(&cli.net, buffer);
            assert(cli.net.states[id].context == &operation);
            assert(cli.net.states[id].state == CON_CLOSING);
        } else {
            networker_cleanup_done(&cli.net, id);
            assert(!cli.net.states[id].context && cli.net.states[id].state == CON_CLOSING);
            assert(buffer->b); // Operation is gone, but transport still owns its pooled copy.
        }
        ContextID other = networker_new_context(&cli.net);
        assert(other > 0 && other != id);
        networker_close_context(&cli.net, other);

        if (return_first) {
            networker_cleanup_done(&cli.net, id);
        } else {
            networker_return_buffer(&cli.net, buffer);
        }
        assert(operation.cleanups == 1 && cli.net.states[id].state == CON_DEAD);
        assert(!buffer->b && cli.pool.buckets[0].available == 1);
        assert(networker_new_context(&cli.net) == id);
        destroy_networker(&cli.net);
        buffer_pool_destroy(&cli.pool);
    }
}

int main(void)
{
    test_invalid_contexts();
    test_buffer_release();
    test_exhaustion_and_reuse();
    test_setup_failures_and_dispatch();
    test_shutdown_returns_buffers();
    test_operation_cleanup();
    test_response_flow();
    test_delayed_cleanup();
    puts("Context tests passed.");
    return 0;
}

// These tests exercise context/storage internals without submitting host requests.
int request_begin(struct Client* cli, ContextID id) {
    (void)cli;
    (void)id;
    return CLIENT_ERR;
}

int request_write(struct Client* cli, ContextID id, struct Buffer* buffer) {
    (void)cli;
    (void)id;
    (void)buffer;
    return CLIENT_ERR;
}

int request_end(struct Client* cli, ContextID id) {
    (void)cli;
    (void)id;
    return CLIENT_ERR;
}

void request_abort(struct Client* cli, ContextID id) {
    (void)cli;
    if (paused_context == id) {
        paused_context = 0; // The host discards any retained response bytes on abort.
    }
    response_aborts++;
}
