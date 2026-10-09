/*
 * Copyright (c) 2026 Jolsho
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "networking/context.h"
#include <string.h>
#include "networking/networker.h"
#include <stdlib.h>
#include <assert.h>

int init_networker(Networker* net) {
    if (!net) {
        return CLIENT_ERR;
    }
    memset(net, 0, sizeof(*net));
    net->free_head = INT16_MAX;
    net->recv_buffers = calloc(MAX_CONNS, sizeof(Buffer));
    net->send_buffers = calloc(MAX_CONNS, sizeof(Buffer));
    if (!net->recv_buffers || !net->send_buffers) {
        free(net->recv_buffers);
        free(net->send_buffers);
        net->recv_buffers = net->send_buffers = NULL;
        return CLIENT_ERR;
    }
    for (ContextID id = 1; id < MAX_CONNS; id++) {
        net->states[id].next = id + 1;
#ifndef PLATFORM_WASM
        net->states[id].fd = -1;
#endif
    }
    net->states[MAX_CONNS - 1].next = INT16_MAX;
    net->free_head = 1;
    return CLIENT_OK;
}

void destroy_networker(Networker* net) {
    if (!net) {
        return;
    }
    for (ContextID id = 1; id < MAX_CONNS; id++) {
        if (net->states[id].state != CON_DEAD) {
            networker_cancel_request(net, id);
        }
        assert(net->states[id].state == CON_DEAD); // Drain retained buffers/callbacks before destruction.
    }
    free(net->recv_buffers);
    free(net->send_buffers);
    memset(net, 0, sizeof(*net));
    net->free_head = INT16_MAX;
}

ContextID networker_new_context(Networker* net) {
    if (!net || !net->recv_buffers || !net->send_buffers ||
        !valid_id(net->free_head)) {
        return -1;
    }
    ContextID id = net->free_head;
    RequestContext* c = &net->states[id];
    net->free_head = c->next;
    memset(c, 0, sizeof(RequestContext));
    c->state = CON_IDLE;
#ifndef PLATFORM_WASM
    c->fd = -1;
#endif
    return id;
}

// Recycle only after operation cleanup and all host ownership have ended.
static void release_context(Networker* net, ContextID id) {
    RequestContext* state = &net->states[id];
    if (state->state != CON_CLOSING || state->context ||
        state->send_owner != BUFFER_CLIENT) {
        return;
    }
    context_release_recv_buffer(net, id);
    context_release_send_buffer(net, id);
    net->since_used_last[id] = 0;

    memset(state, 0, sizeof(*state));
    state->next = net->free_head;
    net->free_head = id;
}

void networker_cleanup_done(Networker* net, ContextID id) {
    if (!net || !valid_id(id) || net->states[id].state == CON_DEAD) {
        return;
    }
    networker_stop_sending(net, id);
    RequestContext* state = &net->states[id];
    state->state = CON_CLOSING;
    state->context = NULL;
    release_context(net, id);
}

void networker_close_context(Networker* net, ContextID id) {
    if (!net || !valid_id(id)) {
        return;
    }
    RequestContext* state = &net->states[id];
    if (state->state == CON_DEAD || state->state == CON_CLOSING) {
        return;
    }
    networker_stop_sending(net, id);
    state->state = CON_CLOSING;

    ParseStateCleanup cleanup = NULL;
    if (net->handlers && state->handler_id < net->handlers_count) {
        cleanup = net->handlers[state->handler_id].cleanup;
    }
    if (!cleanup || cleanup(net->client, id) == CLEANUP_DONE) {
        networker_cleanup_done(net, id);
    }
    // WAIT leaves the operation attached. Its final callback reports cleanup completion.
}

int networker_parse_response(
    Networker* net, ContextID id, uint8_t* bytes,
    uint64_t size, uint64_t* consumed
) {
    if (!consumed) {
        return CLIENT_ERR;
    }
    *consumed = 0;

    if (!valid_id(id)) {
        return CLIENT_INVALID_ID;
    }
    if (!net || !net->handlers) {
        return CLIENT_ERR;
    }

    const RequestContext* state = &net->states[id];
    if (state->state == CON_DEAD || state->state == CON_CLOSING ||
        state->handler_id >= net->handlers_count ||
        !net->handlers[state->handler_id].parse_response) {
        return CLIENT_ERR;
    }

    if (state->response_paused) {
        return CLIENT_OK;
    }

    return net->handlers[state->handler_id].parse_response(
        net->client, id, bytes, size, consumed
    );
}

void networker_pause_response(Networker* net, ContextID id) {
    if (!net || !valid_id(id)) {
        return;
    }
    RequestContext* state = &net->states[id];
    if (state->state == CON_DEAD || state->state == CON_CLOSING ||
        state->response_paused) {
        return;
    }

    state->response_paused = true;
    response_pause(net->client, id);
}

void networker_resume_response(Networker* net, ContextID id) {
    if (!net || !valid_id(id)) {
        return;
    }
    RequestContext* state = &net->states[id];
    if (state->state == CON_DEAD || state->state == CON_CLOSING ||
        !state->response_paused) {
        return;
    }

    state->response_paused = false;
    response_resume(net->client, id);
}

void networker_return_buffer(Networker* net, struct Buffer* buff) {
    if (!net || !buff || !net->send_buffers) {
        return;
    }

    for (ContextID id = 1; id < MAX_CONNS; id++) {
        RequestContext* state = &net->states[id];
        if (buff != &net->send_buffers[id] || state->send_owner != BUFFER_TRANSPORT) {
            continue;
        }

        state->send_owner = BUFFER_CLIENT;
        context_release_send_buffer(net, id);

        release_context(net, id);
        return;
    }
}

int networker_cancel_request(Networker* net, ContextID id) {
    if (!valid_id(id)) {
        return CLIENT_INVALID_ID;
    }
    if (!net || net->states[id].state == CON_DEAD ||
        net->states[id].state == CON_CLOSING) {
        return CLIENT_ERR;
    }

    // Abort may release a host-held buffer, but cannot reenter response dispatch.
    if (net->states[id].request_started) {
        request_abort(net->client, id);
    }
    networker_close_context(net, id);
    return CLIENT_OK;
}

int networker_request_failed(Networker* net, ContextID id) {
    if (!valid_id(id)) {
        return CLIENT_INVALID_ID;
    }
    if (!net || net->states[id].state == CON_DEAD ||
        net->states[id].state == CON_CLOSING) {
        return CLIENT_ERR;
    }

    networker_close_context(net, id);
    return CLIENT_ERR;
}
