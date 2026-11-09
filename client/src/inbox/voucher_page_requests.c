/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "client.h"
#include "inbox/voucher_page_requests.h"
#include "networking/context.h"
#include "networking/dispatch.h"
#include <stdlib.h>

typedef enum VoucherLoadPhase {
    VOUCHER_LOAD_REPLY,
    VOUCHER_LOAD_BLOCK,
    VOUCHER_LOAD_PACKETS,
} VoucherLoadPhase;

typedef struct VoucherPageLoad {
    VoucherLoadPhase phase;
    uint64_t before_block_id;
    uint32_t byte_limit, remaining;
    InboxResponse response;
    VoucherPage page; // Owned staging; no partially fetched page is visible in the client collection.
    int result;
    uint64_t installed_id;
    VoucherPageCallback ready;
    void* context;
} VoucherPageLoad;

CleanupResult voucher_page_cleanup(struct Client* cli, ContextID id) {
    VoucherPageLoad* load = cli->net.states[id].context;
    if (load) {
        VoucherPageLoad saved = *load;
        voucher_page_destroy(&load->page);
        free(load);
        cli->voucher_inbox.request = 0;

        if (saved.ready) {
            const VoucherPage* page = saved.result == CLIENT_PARSE_DONE
                ? voucher_inbox_find_page(&cli->voucher_inbox, saved.installed_id) : NULL;
            saved.ready(cli, id, page, saved.result, saved.context);
        }
    }
    return CLEANUP_DONE;
}

int voucher_inbox_get_page(
    struct Client* cli, uint64_t before_block_id, uint32_t byte_limit,
    VoucherPageCallback ready, void* context, ContextID* id
) {
    if (!cli || !cli->logged_in || !ready || !id || byte_limit < INBOX_BLOCK_HEADER_SIZE) {
        return CLIENT_ERR;
    }
    if (cli->voucher_inbox.request) {
        return CLIENT_CONN_BUSY;
    }

    ContextID request_id = networker_new_context(&cli->net);
    if (!valid_id(request_id)) {
        return CLIENT_CONN_BUSY;
    }
    cli->net.states[request_id].handler_id = HANDLER_ID_VOUCHER_PAGE;
    VoucherPageLoad* load = calloc(1, sizeof(*load));
    cli->net.states[request_id].context = load;
    if (!load) {
        networker_close_context(&cli->net, request_id);
        return CLIENT_ERR;
    }

    load->before_block_id = before_block_id;
    load->byte_limit = byte_limit;
    load->result = CLIENT_ERR;

    Request request = {
        .kind = REQUEST_VOUCHER_INBOX_GET,
        .data.inbox = {.owner = cli->keys.pub, .before_block_id = before_block_id},
    };
    Buffer* send = &cli->net.send_buffers[request_id];
    if (sign_inbox_request(&request, &cli->keys.priv) != 0 ||
        buffer_ensure_min_cap(&cli->pool, send, INBOX_GET_REQUEST_SIZE) != CLIENT_OK ||
        buffer_ensure_min_cap(&cli->pool, &cli->net.recv_buffers[request_id],
                              VOUCHER_SUBMISSION_SIZE) != CLIENT_OK) {
        networker_close_context(&cli->net, request_id);
        return CLIENT_ERR;
    }

    send->size = (uint32_t)marshal_inbox_request(send->b, &request);
    load->ready = ready;
    load->context = context;
    cli->voucher_inbox.request = request_id;
    *id = request_id;
    networker_start_sending(&cli->net, request_id);
    return CLIENT_OK;
}

int voucher_page_handle_response(
    struct Client* cli, ContextID id, uint8_t* bytes, uint64_t size, uint64_t* consumed
) {
    *consumed = size;
    VoucherPageLoad* load = cli->net.states[id].context;
    Buffer* pending = &cli->net.recv_buffers[id];
    uint64_t cursor = 0;
    if (cli->net.states[id].state != CON_RECEIVING) {
        goto failed;
    }

    // Keep only the current header or packet; decoded packets belong to this operation's staging page.
    while (cursor < size) {
        size_t target = load->phase == VOUCHER_LOAD_REPLY ? INBOX_GET_RESPONSE_SIZE
            : load->phase == VOUCHER_LOAD_BLOCK ? INBOX_BLOCK_HEADER_SIZE : VOUCHER_SUBMISSION_SIZE;
        size_t copy = target - pending->size;
        if (copy > size - cursor) {
            copy = (size_t)(size - cursor);
        }
        memcpy(pending->b + pending->size, bytes + cursor, copy);
        pending->size += (uint32_t)copy;
        cursor += copy;
        if (pending->size < target) {
            return CLIENT_OK;
        }

        if (load->phase == VOUCHER_LOAD_REPLY) {
            if (parse_inbox_response(&load->response, REQUEST_VOUCHER_INBOX_GET,
                                     pending->b, pending->size) != 0) {
                goto failed;
            }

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
            load->phase = VOUCHER_LOAD_BLOCK;
        } else if (load->phase == VOUCHER_LOAD_BLOCK) {
            InboxBlockHeader* block = &load->page.block;
            if (parse_inbox_block_header(block, pending->b, pending->size)
                    != INBOX_BLOCK_HEADER_SIZE ||
                !block->id || (load->before_block_id && block->id >= load->before_block_id) ||
                (uint64_t)block->payload_size + INBOX_BLOCK_HEADER_SIZE
                    != load->response.page_size ||
                block->payload_size % VOUCHER_SUBMISSION_SIZE) {
                goto failed;
            }

            // Fixed packet sizes give the exact decoded count before allocating any record storage.
            size_t count = block->payload_size / VOUCHER_SUBMISSION_SIZE;
            if (count > SIZE_MAX / sizeof(*load->page.vouchers)) {
                goto failed;
            }
            if (count) {
                load->page.vouchers = malloc(count * sizeof(*load->page.vouchers));
                if (!load->page.vouchers) {
                    goto failed;
                }
            }
            load->page.has_older = load->response.has_older;
            load->remaining = block->payload_size;
            load->phase = VOUCHER_LOAD_PACKETS;
        } else {
            if (parse_voucher_submission(&load->page.vouchers[load->page.size], pending->b,
                                         pending->size) != VOUCHER_SUBMISSION_SIZE) {
                goto failed;
            }
            load->page.size++;
            load->remaining -= VOUCHER_SUBMISSION_SIZE;
        }
        pending->size = 0;

        if (load->phase == VOUCHER_LOAD_PACKETS && !load->remaining) {
            if (cursor != size) {
                goto failed;
            }

            // Move ownership only after the whole response has arrived; failed refreshes leave old pages intact.
            load->installed_id = load->page.block.id;
            if (voucher_inbox_store_page(&cli->voucher_inbox, &load->page) != CLIENT_OK) {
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
