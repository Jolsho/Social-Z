/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "response_test.h"
#include "client.h"
#include "feed/voucher_queue.h"
#include "feed/voucher.h"
#include "permissions/permission.h"
#include "networking/context.h"
#include "networking/dispatch.h"
#include "sz_client/limits.h"
#include "sz_common/crypto.h"
#include "sz_common/hash.h"
#include <sodium.h>
#include <stdlib.h>

static const HashT feed_id = {{1}}, package_hash = {{0x21}}, package_label = {{0x42}};
static const Key package_key = {{0x73}};
static KeyPair bob, carol;
static VoucherQueue* active;
static struct {
    Buffer* pending[MAX_CONNS];
    bool ended[MAX_CONNS], replied[MAX_CONNS];
    uint8_t bytes[VOUCHER_BATCH_MAX_SIZE];
    size_t size, begins, writes, callbacks, aborts;
    int result, reject_stage;
    bool synchronous, return_in_write, return_on_abort, destroy_on_callback;
} host;

static void respond(struct Client* cli, ContextID id, VoucherBatchStatus status) {
    uint8_t reply[VOUCHER_BATCH_RESPONSE_SIZE];
    marshal_voucher_batch_response(reply, status);
    host.replied[id] = true;
    int expected = status == VOUCHER_BATCH_QUEUED ? CLIENT_PARSE_DONE
        : status == VOUCHER_BATCH_DENIED ? CLIENT_DENIED : CLIENT_OUTBOX_FULL;
    assert(test_parse_response(cli, id, reply, sizeof(reply)) == expected);
    memset(reply, 0xdd, sizeof(reply));
}

static void return_pending(struct Client* cli, ContextID id) {
    if (host.pending[id]) {
        Buffer* buffer = host.pending[id];
        host.pending[id] = NULL;
        client_return_buffer(cli, buffer);
    }
}

int request_begin(struct Client* cli, ContextID id) {
    (void)cli;
    assert(!host.pending[id]);
    host.ended[id] = host.replied[id] = false;
    host.begins++;
    return host.reject_stage == 1 ? CLIENT_ERR : CLIENT_OK;
}

int request_write(struct Client* cli, ContextID id, Buffer* buffer) {
    assert(buffer == &cli->net.send_buffers[id] && !host.pending[id]);
    host.writes++;
    if (host.reject_stage == 2) {
        return CLIENT_ERR;
    }
    assert(verify_voucher_batch_request_signature(buffer->b, buffer->size));
    assert(buffer->b != active->batch.b && buffer->size == active->batch.size);
    assert(memcmp(buffer->b, active->batch.b, buffer->size) == 0);
    Request header = {0};
    assert(parse_request(&header, buffer->b, VOUCHER_BATCH_HEADER_SIZE) == 0);
    assert(header.kind == REQUEST_QUEUE_VOUCHERS);
    assert(memcmp(header.data.voucher_batch.owner.b, cli->keys.pub.b, KEY_SIZE) == 0);
    uint32_t count = header.data.voucher_batch.count;
    assert(count && count <= VOUCHER_BATCH_MAX_COUNT);

    size_t cursor = VOUCHER_BATCH_HEADER_SIZE;
    for (uint32_t i = 0; i < count; i++) {
        VoucherSubmission packet;
        assert(parse_voucher_submission(&packet, buffer->b + cursor,
            buffer->size - cursor) == VOUCHER_SUBMISSION_SIZE);
        assert(packet.feed.nonce.b[0] == active->queued + i + 1);
        Contact* contact = contact_list_find_by_key(&cli->contacts, &packet.voucher.recipient);
        assert(contact);
        HashT contact_hash = hash_perm(&contact->received_permission);
        HashT supplied_contact = hash_perm(&packet.contact), feed_hash = hash_perm(&packet.feed);
        assert(hash_is_equal(&contact_hash, &supplied_contact));
        assert(memcmp(packet.contact.signature.b, contact->received_permission.signature.b,
                      SIGNATURE_SIZE) == 0);
        assert(hash_is_equal(&packet.feed.contact_hash, &contact_hash));
        assert(hash_is_equal(&packet.voucher.permission_hash, &feed_hash));
        assert(hash_is_equal(&packet.voucher.package_hash, &package_hash));
        assert(hash_is_equal(&packet.voucher.source_label, &package_label));
        assert(memcmp(packet.voucher.source_peer_key.b, cli->node_peer_key.b, KEY_SIZE) == 0);
        assert(packet.voucher.package_size == 65536 && packet.voucher.expires_at == 1000);

        // Real recipient keys must open every voucher, including across batch/page boundaries.
        const KeyPair* recipient = memcmp(packet.voucher.recipient.b, bob.pub.b, KEY_SIZE) == 0
            ? &bob : &carol;
        Key rx, tx, recovered;
        assert(auth_session_keys(&rx, &tx, recipient, &cli->keys.pub, true) == 0);
        assert(open_voucher(&recovered, &packet.voucher, &cli->keys.pub,
            &recipient->pub, &rx) == VOUCHER_OK);
        assert(memcmp(recovered.b, package_key.b, KEY_SIZE) == 0);
        sodium_memzero(&rx, sizeof(rx));
        sodium_memzero(&tx, sizeof(tx));
        sodium_memzero(&recovered, sizeof(recovered));
        cursor += VOUCHER_SUBMISSION_SIZE;
    }
    assert(cursor + SIGNATURE_SIZE == buffer->size);
    host.size = buffer->size;
    memcpy(host.bytes, buffer->b, host.size);
    host.pending[id] = buffer;
    if (host.return_in_write) {
        return_pending(cli, id);
    }
    return CLIENT_OK;
}

int request_end(struct Client* cli, ContextID id) {
    if (host.reject_stage == 3) {
        return CLIENT_ERR;
    }
    host.ended[id] = true;
    if (host.synchronous) {
        respond(cli, id, VOUCHER_BATCH_QUEUED);
    }
    return CLIENT_OK;
}

void request_abort(struct Client* cli, ContextID id) {
    host.aborts++;
    if (host.return_on_abort) {
        return_pending(cli, id);
    }
}

static void completed(struct Client* cli, VoucherQueue* queue, int result, void* context) {
    assert(context == &host && queue == active && !queue->request);
    host.callbacks++;
    host.result = result;
    if (host.destroy_on_callback) {
        vouchers_queue_destroy(cli, queue);
    }
}

static struct Client* setup(VoucherQueue* queue, uint8_t post[POST_SIZE]) {
    memset(&host, 0, sizeof(host));
    active = queue;
    struct Client* cli = init_client(0);
    assert(cli && new_keypair(&cli->keys) == 0);
    cli->logged_in = true;
    cli->node_peer_key = (Key){{37}};
    cli->contacts.contacts = calloc(2, sizeof(Contact));
    cli->contacts.size = 2;
    assert(cli->contacts.contacts);
    const KeyPair* peers[] = {&bob, &carol};
    for (size_t i = 0; i < 2; i++) {
        Contact* contact = &cli->contacts.contacts[i];
        contact->public_key = peers[i]->pub;
        assert(create_contact_permission(&contact->received_permission,
                                        peers[i], &cli->keys.pub) == 0);
    }
    if (memcmp(cli->contacts.contacts[0].public_key.b,
               cli->contacts.contacts[1].public_key.b, KEY_SIZE) > 0) {
        Contact swap = cli->contacts.contacts[0];
        cli->contacts.contacts[0] = cli->contacts.contacts[1];
        cli->contacts.contacts[1] = swap;
    }

    assert(feed_collection_reserve(&cli->feeds) == FEED_DIRECTORY_OK);
    cli->feeds.directory.size = 1;
    cli->feeds.directory.entries[0] = (FeedDirectoryEntry){.id = feed_id};
    Feed* feed = &cli->feeds.items[0];
    feed->id = feed_id;
    feed->recipients.pages = calloc(3, sizeof(RecipientPage));
    feed->recipients.size = 3;
    assert(feed->recipients.pages);
    uint8_t sequence = 1;
    for (size_t i = 0; i < 3; i++) {
        RecipientPage* page = &feed->recipients.pages[i];
        page->feed_id = feed_id;
        page->page_number = i;
        if (!i) {
            continue; // Empty pages retain their place in the range.
        }
        page->size = i == 1 ? 1 : 2;
        page->recipients = calloc(page->size, sizeof(FeedRecipient));
        page->permission_storage = calloc(i == 1 ? 60 : 12, sizeof(Perm));
        assert(page->recipients && page->permission_storage);
        size_t offset = 0;
        for (size_t r = 0; r < page->size; r++) {
            FeedRecipient* recipient = &page->recipients[r];
            const KeyPair* peer = peers[r];
            recipient->public_key = peer->pub;
            recipient->permission_count = i == 1 ? 60 : r == 0 ? 10 : 2;
            recipient->permissions = page->permission_storage + offset;
            const Contact* contact = contact_list_find_by_key(&cli->contacts, &peer->pub);
            for (uint32_t p = 0; p < recipient->permission_count; p++) {
                Perm* permission = &recipient->permissions[p];
                *permission = (Perm){.giver = peer->pub, .recipient = cli->keys.pub,
                    .kind = PERMISSION_FEED, .contact_hash = hash_perm(&contact->received_permission)};
                permission->nonce.b[0] = sequence++;
                memset(permission->data, 0xaa, sizeof(permission->data));
                HashT hash = hash_perm(permission);
                assert(sign_hash(&peer->priv, &permission->signature, &hash) == 0);
            }
            offset += recipient->permission_count;
        }
    }
    memset(post, 0, POST_SIZE);
    memcpy(post + POST_ORIGIN_OFFSET, cli->keys.pub.b, KEY_SIZE);
    memcpy(post + POST_PACKAGE_HASH_OFFSET, package_hash.b, HASH_SIZE);
    memcpy(post + POST_PACKAGE_KEY_OFFSET, package_key.b, KEY_SIZE);
    memcpy(post + POST_PACKAGE_LABEL_OFFSET, package_label.b, HASH_SIZE);
    return cli;
}

static void finish_success(struct Client* cli, VoucherQueue* queue, bool response_first) {
    for (size_t polls = 0; queue->request && polls < 20; polls++) {
        ContextID id = queue->request;
        client_poll(cli);
        if (host.ended[id] && !host.replied[id]) {
            if (!response_first) {
                return_pending(cli, id);
            }
            respond(cli, id, VOUCHER_BATCH_QUEUED);
        }
        return_pending(cli, id);
    }
    assert(!queue->request && host.result == CLIENT_PARSE_DONE);
}

static void teardown(struct Client* cli, VoucherQueue* queue) {
    assert(!queue->request);
    vouchers_queue_destroy(cli, queue);
    for (ContextID id = 1; id < MAX_CONNS; id++) {
        return_pending(cli, id);
        assert(cli->net.states[id].state == CON_DEAD);
    }
    for (size_t i = 0; i < BUFFER_BUCKETS; i++) {
        assert(cli->pool.buckets[i].available == cli->pool.buckets[i].capacity);
    }
    destroy_client(cli);
}

static void publication_batches(void) {
    for (int scenario = 0; scenario < 5; scenario++) {
        VoucherQueue queue = {0};
        uint8_t post[POST_SIZE];
        struct Client* cli = setup(&queue, post);
        host.synchronous = scenario == 2;
        host.return_in_write = scenario == 3;
        if (scenario == 4) {
            // Publication consumes admitted state without re-verifying stored permissions.
            for (size_t c = 0; c < cli->contacts.size; c++) {
                cli->contacts.contacts[c].received_permission.signature.b[0] ^= 1;
            }
            RecipientList* list = &cli->feeds.items[0].recipients;
            for (size_t p = 0; p < list->size; p++) {
                RecipientPage* page = &list->pages[p];
                for (size_t r = 0; r < page->size; r++) {
                    FeedRecipient* recipient = &page->recipients[r];
                    for (uint32_t i = 0; i < recipient->permission_count; i++) {
                        recipient->permissions[i].signature.b[0] ^= 1;
                    }
                }
            }
        }
        assert(vouchers_queue(cli, &queue, &feed_id, post, 65536, 1000,
                              completed, &host) == CLIENT_OK);
        memset(post, 0xcc, sizeof(post)); // Post input is not borrowed by the pending operation.
        assert(!host.begins && !host.callbacks);
        assert(vouchers_queue_retry(cli, &queue) == CLIENT_ERR);
        finish_success(cli, &queue, scenario != 1);
        assert(host.callbacks == 1 && host.begins == 2 && queue.queued == 72);
        assert(queue.package_key.b[0] == 0 && queue.shared_key.b[0] == 0 && !queue.batch.b);
        assert(vouchers_queue_retry(cli, &queue) == CLIENT_ERR);
        teardown(cli, &queue);
    }

    VoucherQueue queue = {0};
    uint8_t post[POST_SIZE];
    struct Client* cli = setup(&queue, post);
    recipient_list_destroy(&cli->feeds.items[0].recipients);
    assert(vouchers_queue(cli, &queue, &feed_id, post, 65536, 1000,
                          completed, &host) == CLIENT_OK);
    finish_success(cli, &queue, true);
    assert(!host.begins && host.callbacks == 1 && !queue.queued);
    teardown(cli, &queue);
}

static void retries_preserve_batches(void) {
    VoucherQueue queue = {0};
    uint8_t post[POST_SIZE], saved[VOUCHER_BATCH_MAX_SIZE];
    struct Client* cli = setup(&queue, post);
    assert(vouchers_queue(cli, &queue, &feed_id, post, 65536, 1000,
                          completed, &host) == CLIENT_OK);
    ContextID first = queue.request;
    client_poll(cli);
    respond(cli, first, VOUCHER_BATCH_QUEUED);
    assert(queue.queued == 64);
    client_poll(cli);
    assert(host.begins == 1); // A reply does not release the host's send buffer.
    return_pending(cli, first);
    client_poll(cli);
    assert(host.begins == 2 && queue.batch_count == 8);
    memcpy(saved, host.bytes, host.size);
    size_t size = host.size;
    respond(cli, first, VOUCHER_BATCH_OUTBOX_FULL);
    assert(host.result == CLIENT_OUTBOX_FULL && !queue.request && queue.queued == 64);
    assert(cli->net.states[first].state == CON_CLOSING);

    assert(vouchers_queue_retry(cli, &queue) == CLIENT_OK);
    ContextID retry = queue.request;
    assert(retry != first); // The old send copy can outlive the failed attempt.
    client_poll(cli);
    assert(host.size == size && memcmp(saved, host.bytes, size) == 0);
    return_pending(cli, first);
    finish_success(cli, &queue, true);
    assert(queue.queued == 72 && host.begins == 3 && host.callbacks == 2);
    teardown(cli, &queue);
}

static void failed_attempts_and_split_replies(void) {
    for (int scenario = 0; scenario < 10; scenario++) {
        VoucherQueue queue = {0};
        uint8_t post[POST_SIZE];
        struct Client* cli = setup(&queue, post);
        assert(vouchers_queue(cli, &queue, &feed_id, post, 65536, 1000,
                              completed, &host) == CLIENT_OK);
        ContextID id = queue.request;
        client_poll(cli);
        size_t size = host.size;
        uint8_t saved[VOUCHER_BATCH_MAX_SIZE];
        memcpy(saved, host.bytes, size);
        int expected = CLIENT_ERR;
        if (scenario < 2) {
            respond(cli, id, scenario == 0 ? VOUCHER_BATCH_DENIED : VOUCHER_BATCH_OUTBOX_FULL);
            expected = scenario == 0 ? CLIENT_DENIED : CLIENT_OUTBOX_FULL;
        } else if (scenario == 2) {
            assert(client_request_failed(cli, id) == CLIENT_ERR);
        } else if (scenario == 3 || scenario == 4) {
            host.return_on_abort = scenario == 4;
            assert(client_cancel_request(cli, id) == CLIENT_OK);
        } else {
            uint8_t reply[VOUCHER_BATCH_RESPONSE_SIZE + 1] = {0};
            marshal_voucher_batch_response(reply, VOUCHER_BATCH_QUEUED);
            if (scenario == 5) {
                reply[3] = REQUEST_BLOB_PUT;
            } else if (scenario == 6) {
                reply[5] = 99;
            } else if (scenario == 7) {
                reply[1] = 2;
            }
            if (scenario == 8) {
                assert(test_parse_response(cli, id, reply, sizeof(reply)) == CLIENT_ERR);
            } else {
                assert(test_parse_response(cli, id, reply, 2) == CLIENT_OK);
                assert(!host.callbacks);
                if (scenario == 9) {
                    assert(client_cancel_request(cli, id) == CLIENT_OK);
                } else {
                    assert(test_parse_response(cli, id, reply + 2, 4) == CLIENT_ERR);
                }
            }
            memset(reply, 0xdd, sizeof(reply));
        }
        assert(host.callbacks == 1 && host.result == expected && !queue.request && !queue.queued);
        assert(queue.batch.size == size && memcmp(saved, queue.batch.b, size) == 0);
        return_pending(cli, id);
        assert(vouchers_queue_retry(cli, &queue) == CLIENT_OK);
        client_poll(cli);
        assert(host.size == size && memcmp(saved, host.bytes, size) == 0);
        finish_success(cli, &queue, false);
        assert(queue.queued == 72 && host.callbacks == 2);
        teardown(cli, &queue);
    }

    VoucherQueue queue = {0};
    uint8_t post[POST_SIZE];
    struct Client* cli = setup(&queue, post);
    assert(vouchers_queue(cli, &queue, &feed_id, post, 65536, 1000,
                          completed, &host) == CLIENT_OK);
    ContextID id = queue.request;
    client_poll(cli);
    uint8_t reply[VOUCHER_BATCH_RESPONSE_SIZE];
    marshal_voucher_batch_response(reply, VOUCHER_BATCH_QUEUED);
    for (size_t i = 0; i < sizeof(reply); i++) {
        assert(test_parse_response(cli, id, reply + i, 1) ==
               (i + 1 == sizeof(reply) ? CLIENT_PARSE_DONE : CLIENT_OK));
        reply[i] = 0xdd;
    }
    assert(queue.queued == 64 && !host.callbacks);
    host.replied[id] = true;
    return_pending(cli, id);
    finish_success(cli, &queue, true);
    teardown(cli, &queue);
}

static void failed_setup_and_preparation(void) {
    for (int stage = 1; stage <= 3; stage++) {
        VoucherQueue queue = {0};
        uint8_t post[POST_SIZE];
        struct Client* cli = setup(&queue, post);
        host.reject_stage = stage;
        assert(vouchers_queue(cli, &queue, &feed_id, post, 65536, 1000,
                              completed, &host) == CLIENT_OK);
        client_poll(cli);
        assert(!queue.request && host.callbacks == 1 && host.result == CLIENT_ERR);
        assert(queue.batch.size);
        return_pending(cli, 1);
        host.reject_stage = 0;
        assert(vouchers_queue_retry(cli, &queue) == CLIENT_OK);
        finish_success(cli, &queue, true);
        teardown(cli, &queue);
    }

    VoucherQueue queue = {0};
    uint8_t post[POST_SIZE];
    struct Client* cli = setup(&queue, post);
    assert(vouchers_queue(cli, &queue, &feed_id, post, 0, 1000, completed, &host) == CLIENT_ERR);
    assert(vouchers_queue(cli, &queue, &feed_id, post, SZ_PACKAGE_CIPHERTEXT_MAX + 1,
                          1000, completed, &host) == CLIENT_ERR);
    assert(vouchers_queue(cli, &queue, &feed_id, post, 65536, 0, completed, &host) == CLIENT_ERR);
    memset(post + POST_PACKAGE_LABEL_OFFSET, 0, HASH_SIZE);
    assert(vouchers_queue(cli, &queue, &feed_id, post, 65536, 1000, completed, &host) == CLIENT_ERR);
    memcpy(post + POST_PACKAGE_LABEL_OFFSET, package_label.b, HASH_SIZE);
    HashT absent = {{9}};
    assert(vouchers_queue(cli, &queue, &absent, post, 65536, 1000,
                          completed, &host) == CLIENT_NOT_FOUND);
    post[0] ^= 1;
    assert(vouchers_queue(cli, &queue, &feed_id, post, 65536, 1000,
                          completed, &host) == CLIENT_ERR);
    post[0] ^= 1;
    cli->logged_in = false;
    assert(vouchers_queue(cli, &queue, &feed_id, post, 65536, 1000,
                          completed, &host) == CLIENT_ERR);
    cli->logged_in = true;
    cli->node_peer_key = (Key){{37}};
    assert(!host.callbacks && !host.begins && !queue.ready);
    assert(vouchers_queue(cli, &queue, &feed_id, post, 65536, 1000,
                          completed, &host) == CLIENT_OK);
    assert(client_cancel_request(cli, queue.request) == CLIENT_OK);
    assert(!host.begins && !queue.batch.b && host.callbacks == 1);
    teardown(cli, &queue);

    cli = setup(&queue, post);
    // A stale recipient is an invariant failure, not a silently skipped delivery.
    Contact contacts[2];
    memcpy(contacts, cli->contacts.contacts, sizeof(contacts));
    cli->contacts.contacts[0] = *contact_list_find_by_key(&cli->contacts, &bob.pub);
    cli->contacts.size = 1;
    assert(vouchers_queue(cli, &queue, &feed_id, post, 65536, 1000,
                          completed, &host) == CLIENT_OK);
    client_poll(cli);
    respond(cli, queue.request, VOUCHER_BATCH_QUEUED);
    return_pending(cli, queue.request);
    client_poll(cli);
    assert(!queue.request && host.result == CLIENT_ERR && queue.queued == 64);
    // Preparation failed after some vouchers were sealed; no second batch was sent or cursor advanced.
    assert(host.begins == 1 && !queue.batch.size && queue.permission_index == 4);
    memcpy(cli->contacts.contacts, contacts, sizeof(contacts));
    cli->contacts.size = 2;
    assert(vouchers_queue_retry(cli, &queue) == CLIENT_OK);
    finish_success(cli, &queue, true);
    assert(queue.queued == 72 && host.begins == 2);
    teardown(cli, &queue);
}

static void resource_failures_and_callback_destruction(void) {
    for (size_t available = 0; available <= 1; available++) {
        VoucherQueue queue = {0};
        uint8_t post[POST_SIZE];
        struct Client* cli = setup(&queue, post);
        Buffer held[64];
        size_t count = cli->pool.buckets[2].available - available;
        assert(count <= 64);
        for (size_t i = 0; i < count; i++) {
            size_t capacity = cli->pool.buckets[2].buffer_size;
            held[i].b = buffer_pool_pop(&cli->pool, &capacity);
            held[i].cap = (uint32_t)capacity;
            assert(held[i].b);
        }
        assert(vouchers_queue(cli, &queue, &feed_id, post, 65536, 1000,
                              completed, &host) == CLIENT_OK);
        client_poll(cli);
        assert(host.callbacks == 1 && host.result == CLIENT_ERR && !host.begins);
        assert((queue.batch.size != 0) == (available != 0));
        for (size_t i = 0; i < count; i++) {
            assert(buffer_pool_push(&cli->pool, held[i].b, held[i].cap) == 0);
        }
        assert(vouchers_queue_retry(cli, &queue) == CLIENT_OK);
        finish_success(cli, &queue, true);
        assert(queue.queued == 72);
        teardown(cli, &queue);
    }

    VoucherQueue queue = {0};
    uint8_t post[POST_SIZE];
    struct Client* cli = setup(&queue, post);
    ContextID reserved[MAX_CONNS - 1];
    for (size_t i = 0; i < MAX_CONNS - 1; i++) {
        reserved[i] = networker_new_context(&cli->net);
        assert(valid_id(reserved[i]));
        cli->net.states[reserved[i]].handler_id = HANDLER_ID_CAP;
    }
    assert(vouchers_queue(cli, &queue, &feed_id, post, 65536, 1000,
                          completed, &host) == CLIENT_CONN_BUSY);
    assert(!host.callbacks && !host.begins && !queue.ready && !queue.batch.b);
    for (size_t i = 0; i < MAX_CONNS - 1; i++) {
        networker_close_context(&cli->net, reserved[i]);
    }
    assert(vouchers_queue(cli, &queue, &feed_id, post, 65536, 1000,
                          completed, &host) == CLIENT_OK);
    ContextID id = queue.request;
    client_poll(cli);
    host.destroy_on_callback = true;
    respond(cli, id, VOUCHER_BATCH_DENIED);
    assert(host.callbacks == 1 && !queue.ready && !queue.batch.b);
    assert(host.pending[id] && cli->net.states[id].state == CON_CLOSING);
    teardown(cli, &queue);
}

int main(void) {
    assert(new_keypair(&bob) == 0 && new_keypair(&carol) == 0);
    publication_batches();
    retries_preserve_batches();
    failed_attempts_and_split_replies();
    failed_setup_and_preparation();
    resource_failures_and_callback_destruction();
    return 0;
}
