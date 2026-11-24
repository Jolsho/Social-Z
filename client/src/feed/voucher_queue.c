/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "client.h"
#include "feed/voucher_queue.h"
#include "feed/voucher.h"
#include "networking/context.h"
#include "networking/dispatch.h"
#include "sz_client/limits.h"
#include "sz_common/crypto.h"
#include <assert.h>
#include <sodium.h>

static int prepare_voucher_batch(struct Client* cli, VoucherQueue* queue) {
    size_t page_index = queue->page_index, recipient_index = queue->recipient_index;
    uint32_t permission_index = queue->permission_index, count = 0;
    size_t offset = VOUCHER_BATCH_HEADER_SIZE;

    while (page_index < queue->recipients->size && count < VOUCHER_BATCH_MAX_COUNT) {
        const RecipientPage* page = &queue->recipients->pages[page_index];
        if (recipient_index == page->size) {
            page_index++;
            recipient_index = 0;
            continue;
        }
        const FeedRecipient* recipient = &page->recipients[recipient_index];
        if (permission_index == recipient->permission_count) {
            recipient_index++;
            permission_index = 0;
            continue;
        }

        if (!queue->contact || memcmp(queue->contact->public_key.b,
                                     recipient->public_key.b, KEY_SIZE) != 0) {
            queue->contact = contact_list_find_by_key(&cli->contacts, &recipient->public_key);
            Key unused;
            int derived = queue->contact ? auth_session_keys(
                &unused, &queue->shared_key, &cli->keys, &recipient->public_key, false
            ) : -1;
            sodium_memzero(&unused, sizeof(unused));
            if (derived != 0) {
                queue->contact = NULL;
                return CLIENT_ERR;
            }
        }
        if (!count && buffer_ensure_min_cap(
                &cli->pool, &queue->batch, VOUCHER_BATCH_MAX_SIZE
            ) != CLIENT_OK) {
            return CLIENT_ERR;
        }

        VoucherSubmission packet = {
            .contact = queue->contact->received_permission,
            .feed = recipient->permissions[permission_index],
            .voucher = {
                .recipient = recipient->public_key,
                .package_hash = queue->package_hash,
                .package_size = queue->package_size,
                .expires_at = queue->expires_at,
                .source_peer_key = queue->source_peer_key,
                .source_label = queue->source_label,
            },
        };
        packet.voucher.permission_hash = hash_perm(&packet.feed);
        if (seal_voucher(&packet.voucher, &cli->keys, &queue->package_key,
                         &queue->shared_key) != VOUCHER_OK ||
            marshal_voucher_submission(queue->batch.b + offset, &packet) != VOUCHER_SUBMISSION_SIZE) {
            return CLIENT_ERR;
        }
        offset += VOUCHER_SUBMISSION_SIZE;
        permission_index++;
        count++;
    }
    if (!count) {
        return CLIENT_PARSE_DONE;
    }

    Request header = {.kind = REQUEST_QUEUE_VOUCHERS,
        .data.voucher_batch = {.owner = cli->keys.pub, .count = count}};
    marshal_voucher_batch_request(queue->batch.b, &header);
    offset += SIGNATURE_SIZE;
    if (sign_voucher_batch_request(queue->batch.b, offset, &cli->keys.priv) != 0) {
        return CLIENT_ERR;
    }

    // Advance only after a complete signed snapshot exists. Failed preparation skips no permissions.
    queue->batch.size = (uint32_t)offset;
    queue->batch_count = count;
    queue->page_index = page_index;
    queue->recipient_index = recipient_index;
    queue->permission_index = permission_index;
    return CLIENT_OK;
}

CleanupResult vouchers_queue_cleanup(struct Client* cli, ContextID id) {
    VoucherQueue* queue = cli->net.states[id].context;
    if (queue->result == CLIENT_PARSE_DONE) {
        if (queue->batch.b) {
            sodium_memzero(queue->batch.b, queue->batch.cap);
            buffer_pool_push(&cli->pool, queue->batch.b, queue->batch.cap);
            queue->batch = (Buffer){0};
        }
        sodium_memzero(&queue->package_key, sizeof(queue->package_key));
        sodium_memzero(&queue->shared_key, sizeof(queue->shared_key));
        queue->contact = NULL;
    }

    // The host may still own its separate send copy; the caller can retry or destroy this state now.
    queue->request = 0;
    queue->ready(cli, queue, queue->result, queue->context);
    return CLEANUP_DONE;
}

int vouchers_queue_send_next(struct Client* cli, ContextID id) {
    VoucherQueue* queue = cli->net.states[id].context;
    if (!queue->batch.size) {
        int result = prepare_voucher_batch(cli, queue);
        if (result == CLIENT_PARSE_DONE) {
            queue->result = result;
            networker_close_context(&cli->net, id);
            return CLIENT_OK;
        }
        if (result != CLIENT_OK) {
            return result;
        }
    }

    // Only the snapshot survives retry. The host owns this copy until client_return_buffer.
    Buffer* buffer = &cli->net.send_buffers[id];
    if (buffer_ensure_min_cap(&cli->pool, buffer, queue->batch.size) != CLIENT_OK) {
        return CLIENT_ERR;
    }
    memcpy(buffer->b, queue->batch.b, queue->batch.size);
    buffer->size = queue->batch.size;
    networker_stop_sending(&cli->net, id);
    return context_send_request(&cli->net, id);
}

int vouchers_queue_handle_response(
    struct Client* cli, ContextID id, uint8_t* bytes, uint64_t size, uint64_t* consumed
) {
    *consumed = size;
    RequestContext* state = &cli->net.states[id];
    VoucherQueue* queue = state->context;
    if (state->state != CON_RECEIVING || size > sizeof(queue->reply) - queue->reply_size) {
        networker_close_context(&cli->net, id);
        return CLIENT_ERR;
    }
    memcpy(queue->reply + queue->reply_size, bytes, size);
    queue->reply_size += size;
    if (queue->reply_size < sizeof(queue->reply)) {
        return CLIENT_OK;
    }

    VoucherBatchStatus status;
    if (parse_voucher_batch_response(&status, queue->reply, sizeof(queue->reply)) != 0) {
        networker_close_context(&cli->net, id);
        return CLIENT_ERR;
    }
    if (status != VOUCHER_BATCH_QUEUED) {
        queue->result = status == VOUCHER_BATCH_DENIED ? CLIENT_DENIED : CLIENT_OUTBOX_FULL;
        int result = queue->result;
        networker_close_context(&cli->net, id);
        return result;
    }

    queue->queued += queue->batch_count;
    queue->batch.size = 0;
    queue->batch_count = 0;
    queue->reply_size = 0;
    state->request_started = false;
    // Polling waits for the previous send buffer before sealing or submitting another batch.
    networker_start_sending(&cli->net, id);
    return CLIENT_PARSE_DONE;
}

int vouchers_queue_retry(struct Client* cli, VoucherQueue* queue) {
    if (!cli->logged_in || !queue->ready || queue->request || queue->result == CLIENT_PARSE_DONE) {
        return CLIENT_ERR;
    }
    ContextID id = networker_new_context(&cli->net);
    if (!valid_id(id)) {
        return CLIENT_CONN_BUSY;
    }

    queue->request = id;
    queue->result = CLIENT_ERR;
    queue->reply_size = 0;
    cli->net.states[id].handler_id = HANDLER_ID_VOUCHER_QUEUE;
    cli->net.states[id].context = queue;
    networker_start_sending(&cli->net, id);
    return CLIENT_OK;
}

int vouchers_queue(
    struct Client* cli, VoucherQueue* queue, const HashT* feed_id,
    const uint8_t post[POST_SIZE], uint64_t package_size, uint64_t expires_at,
    VoucherQueueCallback ready, void* context
) {
    assert(!queue->ready && ready);
    if (!cli->logged_in || !package_size || package_size > SZ_PACKAGE_CIPHERTEXT_MAX ||
        !expires_at || key_is_zero(&cli->node_peer_key) ||
        sodium_is_zero(post + POST_PACKAGE_LABEL_OFFSET, HASH_SIZE) ||
        memcmp(post + POST_ORIGIN_OFFSET, cli->keys.pub.b, KEY_SIZE) != 0) {
        return CLIENT_ERR;
    }
    Feed* feed = feed_collection_find(&cli->feeds, feed_id);
    if (!feed) {
        return CLIENT_NOT_FOUND;
    }

    queue->recipients = &feed->recipients;
    post_get_package_label(post, &queue->source_label);
    memcpy(queue->package_hash.b, post + POST_PACKAGE_HASH_OFFSET, HASH_SIZE);
    memcpy(queue->package_key.b, post + POST_PACKAGE_KEY_OFFSET, KEY_SIZE);
    queue->source_peer_key = cli->node_peer_key;
    queue->package_size = package_size;
    queue->expires_at = expires_at;
    queue->ready = ready;
    queue->context = context;
    int result = vouchers_queue_retry(cli, queue);
    if (result != CLIENT_OK) {
        vouchers_queue_destroy(cli, queue);
    }
    return result;
}

void vouchers_queue_destroy(struct Client* cli, VoucherQueue* queue) {
    assert(!queue->request);
    if (queue->batch.b) {
        sodium_memzero(queue->batch.b, queue->batch.cap);
        buffer_pool_push(&cli->pool, queue->batch.b, queue->batch.cap);
    }
    sodium_memzero(queue, sizeof(*queue));
}
