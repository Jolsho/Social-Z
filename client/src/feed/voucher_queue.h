/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#pragma once

#include "feed/recipient_page.h"
#include "feed/post.h"
#include "contacts/contacts.h"
#include "networking/networker.h"
#include "sz_common/requests/voucher_batch.h"

struct VoucherQueue;
typedef void (*VoucherQueueCallback)(
    struct Client* cli, struct VoucherQueue* queue, int result, void* context
);

typedef struct VoucherQueue {
    ContextID request;
    const RecipientList* recipients; // Borrowed from the selected feed through completion/retry.
    size_t page_index, recipient_index;
    uint32_t permission_index; // First permission not yet sealed into a batch.
    const Contact* contact; // Cached lookup supplies the peer's full CONTACT permission.
    Key shared_key; // Transmit key reused while iterating this recipient's permissions.

    HashT package_hash;
    Key package_key;
    Key source_peer_key;
    uint64_t package_size, expires_at;
    Buffer batch; // Owned pooled snapshot; failure/retry preserves the exact signed bytes.
    uint32_t batch_count;
    uint64_t queued; // Packets acknowledged by our node, not delivered to peers.
    uint8_t reply[VOUCHER_BATCH_RESPONSE_SIZE], reply_size;
    // Small replies may arrive across several host calls.
    int result;

    VoucherQueueCallback ready;
    void* context;
} VoucherQueue;

// Queue vouchers after post_publish succeeds; this does not upload packages or alter the feed.
// Load the selected feed's complete recipient range with recipient_list_get before calling.
// Permissions are trusted admission-time state; no per-voucher verification or body decryption occurs.
// Copies post fields and the logged-in node key. The package must be stored on that node. Caller chooses future UTC expiry; package_size counts prepared ciphertext bytes.
// Start zeroed, keep state stable, and serialize contact/feed/recipient edits through retries/destruction.
// CLIENT_OK queues work; polling seals and signs at most one 64-packet batch per step.
// ready runs once per attempt: DONE means all batches durably queued on our node, including an empty list.
// DENIED/OUTBOX_FULL report node rejection; ERR reports transport, parsing, pool, or preparation failure.
// Immediate errors queue no callback. Cancel via client_cancel_request(queue->request).
int vouchers_queue(
    struct Client* cli, VoucherQueue* queue, const HashT* feed_id,
    const uint8_t post[POST_SIZE], uint64_t package_size, uint64_t expires_at,
    VoucherQueueCallback ready, void* context
);

// Retry an inactive failed attempt. Resend a retained batch before advancing further.
// Earlier acknowledged batches are skipped; a lost reply may cause an idempotent resubmission.
int vouchers_queue_retry(struct Client* cli, VoucherQueue* queue);

// Only after the attempt's callback; wipe keys and return the retained pooled snapshot.
void vouchers_queue_destroy(struct Client* cli, VoucherQueue* queue);

int vouchers_queue_send_next(struct Client* cli, ContextID id);
int vouchers_queue_handle_response(
    struct Client* cli, ContextID id, uint8_t* bytes, uint64_t size, uint64_t* consumed
);
CleanupResult vouchers_queue_cleanup(struct Client* cli, ContextID id);
