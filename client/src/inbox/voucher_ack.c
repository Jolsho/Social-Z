/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "client.h"
#include "inbox/voucher_page_requests.h"
#include "networking/context.h"
#include "networking/dispatch.h"
#include <stdlib.h>

typedef struct VoucherAck {
    uint32_t count;
    uint8_t reply[HASH_BATCH_RESPONSE_SIZE], received;
    int result;
    VoucherAckCallback ready;
    void* context;
    HashT hashes[]; // Owned IDs survive input release and an early host send-buffer return.
} VoucherAck;

CleanupResult voucher_ack_cleanup(struct Client* cli, ContextID id) {
    VoucherAck* ack = cli->net.states[id].context;
    if (ack) {
        VoucherAckCallback ready = ack->ready;
        void* context = ack->context;
        int result = ack->result;
        free(ack);
        cli->voucher_inbox.request = 0;
        if (ready) {
            ready(cli, id, result, context);
        }
    }
    return CLEANUP_DONE;
}

int voucher_inbox_acknowledge(
    struct Client* cli, const HashT* hashes, uint32_t count,
    VoucherAckCallback ready, void* context, ContextID* id
) {
    if (!cli || !cli->logged_in || !hashes || !count || !ready || !id) {
        return CLIENT_ERR;
    }
    if (cli->voucher_inbox.request) {
        return CLIENT_CONN_BUSY;
    }
    uint64_t size = HASH_BATCH_REQUEST_BASE_SIZE + (uint64_t)count * HASH_SIZE;
    if (size > cli->pool.buckets[BUFFER_BUCKETS - 1].buffer_size) {
        return CLIENT_ERR;
    }

    ContextID request_id = networker_new_context(&cli->net);
    if (!valid_id(request_id)) {
        return CLIENT_CONN_BUSY;
    }
    cli->net.states[request_id].handler_id = HANDLER_ID_VOUCHER_ACK;
    VoucherAck* ack = calloc(1, sizeof(*ack) + (size_t)count * sizeof(*hashes));
    cli->net.states[request_id].context = ack;
    if (!ack) {
        networker_close_context(&cli->net, request_id);
        return CLIENT_ERR;
    }
    ack->count = count;
    ack->result = CLIENT_ERR;
    memcpy(ack->hashes, hashes, (size_t)count * sizeof(*hashes));

    Request request = {.kind = REQUEST_VOUCHER_INBOX_ACK, .data.hash_batch = {
        .owner = cli->keys.pub, .hashes = ack->hashes, .count = count,
    }};
    Buffer* send = &cli->net.send_buffers[request_id];
    if (sign_hash_batch_request(&request, &cli->keys.priv) != 0 ||
        buffer_ensure_min_cap(&cli->pool, send, (uint32_t)size) != CLIENT_OK) {
        networker_close_context(&cli->net, request_id);
        return CLIENT_ERR;
    }
    send->size = (uint32_t)marshal_hash_batch_request(send->b, &request);

    ack->ready = ready;
    ack->context = context;
    cli->voucher_inbox.request = request_id;
    *id = request_id;
    networker_start_sending(&cli->net, request_id);
    return CLIENT_OK;
}

int voucher_ack_handle_response(
    struct Client* cli, ContextID id, uint8_t* bytes, uint64_t size, uint64_t* consumed
) {
    *consumed = size;
    VoucherAck* ack = cli->net.states[id].context;
    int result;
    if (cli->net.states[id].state != CON_RECEIVING ||
        size > sizeof(ack->reply) - ack->received) {
        goto done;
    }
    if (size) {
        memcpy(ack->reply + ack->received, bytes, size);
    }
    ack->received += (uint8_t)size;
    if (ack->received < sizeof(ack->reply)) {
        return CLIENT_OK;
    }

    HashBatchStatus status;
    if (parse_hash_batch_response(&status, REQUEST_VOUCHER_INBOX_ACK,
                                  ack->reply, sizeof(ack->reply)) != 0) {
        goto done;
    }
    ack->result = status == HASH_BATCH_APPLIED ? CLIENT_PARSE_DONE : CLIENT_DENIED;
    if (status == HASH_BATCH_APPLIED) {
        // Keep unacknowledged packets in order. The edit lock keeps these pages stable until cleanup.
        for (size_t i = 0; i < cli->voucher_inbox.size; i++) {
            VoucherPage* page = &cli->voucher_inbox.pages[i];
            size_t kept = 0;
            for (size_t j = 0; j < page->size; j++) {
                HashT hash = hash_voucher(&page->vouchers[j].voucher);
                bool acknowledged = false;
                for (uint32_t k = 0; k < ack->count; k++) {
                    if (memcmp(hash.b, ack->hashes[k].b, HASH_SIZE) == 0) {
                        acknowledged = true;
                        break;
                    }
                }
                if (!acknowledged) {
                    page->vouchers[kept++] = page->vouchers[j];
                }
            }
            if (kept != page->size) {
                page->block.payload_size -= (uint32_t)((page->size - kept) * VOUCHER_SUBMISSION_SIZE);
                memset(page->vouchers + kept, 0, (page->size - kept) * sizeof(*page->vouchers));
                page->size = kept;
            }
        }
    }

done:
    result = ack->result;
    networker_close_context(&cli->net, id);
    return result;
}
