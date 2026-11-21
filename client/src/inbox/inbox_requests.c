/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "client.h"
#include "inbox/inbox_requests.h"
#include "networking/context.h"
#include "networking/dispatch.h"
#include <stdlib.h>

typedef enum InboxLoadPhase {
    INBOX_LOAD_REPLY,
    INBOX_LOAD_BLOCK,
    INBOX_LOAD_MESSAGES,
} InboxLoadPhase;

typedef struct InboxPageLoad {
    InboxLoadPhase phase;
    uint64_t before_block_id;
    uint32_t byte_limit, remaining;
    InboxResponse response;
    InboxPage page; // Owned staging; decoded messages move into cli->inbox only on full success.
    int result;
    uint64_t installed_id;
    InboxPageCallback ready;
    void* context;
} InboxPageLoad;

CleanupResult inbox_page_cleanup(struct Client* cli, ContextID id) {
    InboxPageLoad* load = cli->net.states[id].context;
    if (load) {
        InboxPageLoad saved = *load;
        inbox_page_destroy(&load->page);
        free(load);
        cli->inbox.request = 0;
        if (saved.ready) {
            const InboxPage* page = saved.result == CLIENT_PARSE_DONE
                ? inbox_find_page(&cli->inbox, saved.installed_id) : NULL;
            saved.ready(cli, id, page, saved.result, saved.context);
        }
    }
    return CLEANUP_DONE;
}

int inbox_send_request(struct Client* cli, ContextID id) {
    networker_stop_sending(&cli->net, id);
    return context_send_request(&cli->net, id);
}

int inbox_get_page(
    struct Client* cli, uint64_t before_block_id, uint32_t byte_limit,
    InboxPageCallback ready, void* context, ContextID* id
) {
    if (!cli || !cli->logged_in || !ready || !id || byte_limit < INBOX_BLOCK_HEADER_SIZE) {
        return CLIENT_ERR;
    }
    if (cli->inbox.request || cli->inbox.reply_pass) {
        return CLIENT_CONN_BUSY;
    }
    ContextID request_id = networker_new_context(&cli->net);
    if (!valid_id(request_id)) {
        return CLIENT_CONN_BUSY;
    }
    cli->net.states[request_id].handler_id = HANDLER_ID_INBOX_PAGE;
    InboxPageLoad* load = calloc(1, sizeof(*load));
    cli->net.states[request_id].context = load;
    if (!load) {
        networker_close_context(&cli->net, request_id);
        return CLIENT_ERR;
    }
    load->before_block_id = before_block_id;
    load->byte_limit = byte_limit;
    load->result = CLIENT_ERR;

    Request request = {.kind = REQUEST_INBOX_GET,
        .data.inbox = {.owner = cli->keys.pub, .before_block_id = before_block_id}};
    Buffer* send = &cli->net.send_buffers[request_id];
    if (sign_inbox_request(&request, &cli->keys.priv) != 0 ||
        buffer_ensure_min_cap(&cli->pool, send, INBOX_GET_REQUEST_SIZE) != CLIENT_OK ||
        buffer_ensure_min_cap(&cli->pool, &cli->net.recv_buffers[request_id],
                              INBOX_RECORD_MAX_SIZE) != CLIENT_OK) {
        networker_close_context(&cli->net, request_id);
        return CLIENT_ERR;
    }
    send->size = (uint32_t)marshal_inbox_request(send->b, &request);
    load->ready = ready;
    load->context = context;
    cli->inbox.request = request_id;
    *id = request_id;
    networker_start_sending(&cli->net, request_id);
    return CLIENT_OK;
}

int inbox_page_handle_response(
    struct Client* cli, ContextID id, uint8_t* bytes, uint64_t size, uint64_t* consumed
) {
    *consumed = size;
    InboxPageLoad* load = cli->net.states[id].context;
    Buffer* pending = &cli->net.recv_buffers[id];
    uint64_t cursor = 0;
    if (cli->net.states[id].state != CON_RECEIVING) {
        goto failed;
    }

    while (cursor < size || pending->size) {
        size_t target = load->phase == INBOX_LOAD_REPLY ? INBOX_GET_RESPONSE_SIZE
            : load->phase == INBOX_LOAD_BLOCK ? INBOX_BLOCK_HEADER_SIZE
            : load->remaining < INBOX_RECORD_MAX_SIZE ? load->remaining : INBOX_RECORD_MAX_SIZE;
        size_t copy = target - pending->size;
        if (copy > size - cursor) {
            copy = (size_t)(size - cursor);
        }
        if (copy) {
            memcpy(pending->b + pending->size, bytes + cursor, copy);
        }
        pending->size += (uint32_t)copy;
        cursor += copy;

        if (load->phase == INBOX_LOAD_REPLY) {
            if (pending->size < INBOX_GET_RESPONSE_SIZE) {
                return CLIENT_OK;
            }
            if (parse_inbox_response(&load->response, REQUEST_INBOX_GET,
                                     pending->b, pending->size) != 0) {
                goto failed;
            }
            pending->size = 0;
            if (load->response.status == INBOX_RESPONSE_DENIED || !load->response.page_size) {
                if (cursor != size) {
                    goto failed;
                }
                load->result = load->response.status == INBOX_RESPONSE_DENIED
                    ? CLIENT_DENIED : CLIENT_NOT_FOUND;
                int result = load->result;
                networker_close_context(&cli->net, id);
                return result;
            }
            if (load->response.page_size < INBOX_BLOCK_HEADER_SIZE ||
                load->response.page_size > load->byte_limit) {
                goto failed;
            }
            load->phase = INBOX_LOAD_BLOCK;
        } else if (load->phase == INBOX_LOAD_BLOCK) {
            if (pending->size < INBOX_BLOCK_HEADER_SIZE) {
                return CLIENT_OK;
            }
            InboxBlockHeader* block = &load->page.block;
            if (parse_inbox_block_header(block, pending->b, pending->size) != INBOX_BLOCK_HEADER_SIZE ||
                !block->id || (load->before_block_id && block->id >= load->before_block_id) ||
                (uint64_t)block->payload_size + INBOX_BLOCK_HEADER_SIZE != load->response.page_size) {
                goto failed;
            }
            load->page.has_older = load->response.has_older;
            load->remaining = block->payload_size;
            load->phase = INBOX_LOAD_MESSAGES;
            pending->size = 0;
        } else {
            InboxRecord record;
            int parsed = parse_inbox_record(&record, pending->b, pending->size);
            if (parsed < 0 || (!parsed && pending->size == target)) {
                goto failed;
            }
            if (!parsed) {
                return CLIENT_OK;
            }

            // Grow typed records only; at most one bounded wire fragment remains in the pool buffer.
            InboxPage* page = &load->page;
            if (page->size == page->cap) {
                size_t capacity = page->cap ? page->cap * 2 : 8;
                size_t maximum = page->block.payload_size / INBOX_INVITATION_SIZE;
                if (capacity > maximum) {
                    capacity = maximum;
                }
                if (capacity > SIZE_MAX / sizeof(*page->messages)) {
                    goto failed;
                }
                InboxRecord* messages = realloc(page->messages, capacity * sizeof(*messages));
                if (!messages) {
                    goto failed;
                }
                page->messages = messages;
                page->cap = capacity;
            }
            page->messages[page->size++] = record;
            load->remaining -= (uint32_t)parsed;
            pending->size -= (uint32_t)parsed;
            memmove(pending->b, pending->b + parsed, pending->size);
        }

        if (load->phase == INBOX_LOAD_MESSAGES && !load->remaining) {
            if (cursor != size) {
                goto failed;
            }
            load->installed_id = load->page.block.id;
            if (inbox_store_page(&cli->inbox, &load->page) != CLIENT_OK) {
                goto failed;
            }
            load->result = CLIENT_PARSE_DONE;
            networker_close_context(&cli->net, id);
            return CLIENT_PARSE_DONE;
        }
    }
    return CLIENT_OK;

failed:
    networker_close_context(&cli->net, id);
    return CLIENT_ERR;
}
