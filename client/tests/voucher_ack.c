/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "response_test.h"
#include "client.h"
#include "inbox/voucher_page_requests.h"
#include "sz_common/crypto.h"
#include <stdlib.h>

static struct {
    Buffer* pending;
    HashT hashes[3];
    size_t callbacks, writes;
    int result, reject;
    bool synchronous, return_in_write, unload;
} host;

static void assert_pages(struct Client* cli, bool acknowledged) {
    VoucherPage* page = voucher_inbox_find_page(&cli->voucher_inbox, 30);
    assert(page && page->size == (acknowledged ? 2 : 3));
    assert(page->block.payload_size == page->size * VOUCHER_SUBMISSION_SIZE);
    assert(page->vouchers[0].voucher.package_hash.b[0] == 1);
    assert(page->vouchers[page->size - 1].voucher.package_hash.b[0] == 3);
    page = voucher_inbox_find_page(&cli->voucher_inbox, 20);
    assert(page && page->size == (acknowledged ? 1 : 2));
    assert(page->block.payload_size == page->size * VOUCHER_SUBMISSION_SIZE);
    assert(page->vouchers[page->size - 1].voucher.package_hash.b[0] == 2);
    assert(page->vouchers[page->size - 1].voucher.permission_hash.b[0] == 43);
    page = voucher_inbox_find_page(&cli->voucher_inbox, 10);
    assert(page && !page->size && !page->vouchers); // Empty blocks need no array.
}

static void completed(struct Client* cli, ContextID id, int result, void* context) {
    assert(context == &host && !cli->voucher_inbox.request);
    assert(cli->net.states[id].state == CON_CLOSING);
    host.callbacks++;
    host.result = result;
    assert_pages(cli, result == CLIENT_PARSE_DONE);
    if (host.unload) {
        while (cli->voucher_inbox.size) {
            voucher_inbox_remove_page(&cli->voucher_inbox, cli->voucher_inbox.pages[0].block.id);
        }
    }
}

static void return_pending(struct Client* cli) {
    if (host.pending) {
        Buffer* buffer = host.pending;
        host.pending = NULL;
        client_return_buffer(cli, buffer);
    }
}

static void unexpected_page(
    struct Client* cli, ContextID id, const VoucherPage* page, int result, void* context
) {
    (void)cli;
    (void)id;
    (void)page;
    (void)result;
    (void)context;
    assert(0 && "voucher pull should be blocked by acknowledgement");
}

static void respond(struct Client* cli, ContextID id) {
    uint8_t reply[HASH_BATCH_RESPONSE_SIZE];
    marshal_hash_batch_response(reply, REQUEST_VOUCHER_INBOX_ACK, HASH_BATCH_APPLIED);
    assert(test_parse_response(cli, id, reply, sizeof(reply)) == CLIENT_PARSE_DONE);
}

int request_begin(struct Client* cli, ContextID id) {
    (void)cli;
    (void)id;
    return host.reject == 1 ? CLIENT_ERR : CLIENT_OK;
}

int request_write(struct Client* cli, ContextID id, Buffer* buffer) {
    assert(!host.pending && buffer == &cli->net.send_buffers[id]);
    if (host.reject == 2) {
        return CLIENT_ERR;
    }
    HashT hashes[3];
    Request request = {.data.hash_batch = {.hashes = hashes, .capacity = 3}};
    assert(parse_request(&request, buffer->b, buffer->size) == 0);
    assert(request.kind == REQUEST_VOUCHER_INBOX_ACK && valid_hash_batch_request(&request));
    assert(request.data.hash_batch.count == 3 && !request.data.hash_batch.expires);
    assert(memcmp(request.data.hash_batch.owner.b, cli->keys.pub.b, KEY_SIZE) == 0);
    assert(memcmp(hashes, host.hashes, sizeof(hashes)) == 0);
    host.writes++;
    host.pending = buffer;
    if (host.return_in_write) {
        return_pending(cli);
    }
    return CLIENT_OK;
}

int request_end(struct Client* cli, ContextID id) {
    if (host.reject == 3) {
        return CLIENT_ERR;
    }
    if (host.synchronous) {
        respond(cli, id);
    }
    return CLIENT_OK;
}

void request_abort(struct Client* cli, ContextID id) {
    (void)cli;
    (void)id;
}

static struct Client* setup(void) {
    memset(&host, 0, sizeof(host));
    struct Client* cli = init_client(0);
    assert(cli && new_keypair(&cli->keys) == 0);
    cli->logged_in = true;
    VoucherSubmission packet = {
        .contact = {.kind = PERMISSION_CONTACT},
        .feed = {.kind = PERMISSION_FEED},
        .voucher = {.sender = {{17}}, .recipient = cli->keys.pub},
    };
    for (uint64_t block = 30; block >= 10; block -= 10) {
        VoucherPage page = {.block = {.id = block, .expires_at = 3000}, .has_older = block > 10};
        page.size = block == 30 ? 3 : block == 20 ? 2 : 0;
        if (page.size) {
            page.vouchers = malloc(page.size * sizeof(*page.vouchers));
            assert(page.vouchers);
            for (size_t i = 0; i < page.size; i++) {
                packet.voucher.package_hash.b[0] = block == 30 ? (uint8_t)(i + 1) : 2;
                // The same package under a different permission remains a separate delivery.
                packet.voucher.permission_hash.b[0] = block == 20 && i == 1 ? 43 : 0;
                page.vouchers[i] = packet;
            }
        }
        page.block.payload_size = (uint32_t)(page.size * VOUCHER_SUBMISSION_SIZE);
        assert(voucher_inbox_store_page(&cli->voucher_inbox, &page) == CLIENT_OK);
    }
    VoucherPage* page = voucher_inbox_find_page(&cli->voucher_inbox, 30);
    host.hashes[0] = hash_voucher(&page->vouchers[1].voucher);
    host.hashes[1] = (HashT){{99}}; // Missing remote/local IDs are harmless.
    host.hashes[2] = host.hashes[0]; // Repeated IDs must not double-remove a packet.
    return cli;
}

static ContextID start(struct Client* cli) {
    ContextID id;
    HashT hashes[3];
    memcpy(hashes, host.hashes, sizeof(hashes));
    assert(voucher_inbox_acknowledge(cli, hashes, 3, completed, &host, &id) == CLIENT_OK);
    memset(hashes, 0xa5, sizeof(hashes)); // Both sending and local pruning own their inputs.
    assert(cli->voucher_inbox.request == id);
    return id;
}

static void teardown(struct Client* cli, ContextID id) {
    assert(!cli->voucher_inbox.request && !cli->inbox.request);
    return_pending(cli);
    assert(cli->net.states[id].state == CON_DEAD);
    for (size_t i = 0; i < BUFFER_BUCKETS; i++) {
        assert(cli->pool.buckets[i].available == cli->pool.buckets[i].capacity);
    }
    destroy_client(cli);
}

static void acknowledged_batches(void) {
    for (int scenario = 0; scenario < 5; scenario++) {
        struct Client* cli = setup();
        host.synchronous = scenario == 1;
        host.return_in_write = scenario == 2;
        host.unload = scenario == 3;
        ContextID id = start(cli), ignored;
        assert(!host.writes && !host.callbacks);
        assert(voucher_inbox_acknowledge(cli, host.hashes, 3, completed, &host, &ignored)
               == CLIENT_CONN_BUSY);
        assert(voucher_inbox_get_page(cli, 0, 65536, unexpected_page, NULL, &ignored)
               == CLIENT_CONN_BUSY);
        assert_pages(cli, false);
        client_poll(cli);
        if (!host.synchronous) {
            uint8_t reply[HASH_BATCH_RESPONSE_SIZE];
            marshal_hash_batch_response(reply, REQUEST_VOUCHER_INBOX_ACK, HASH_BATCH_APPLIED);
            for (size_t i = 0; i < sizeof(reply); i++) {
                assert(test_parse_response(cli, id, reply + i, 1) ==
                       (i + 1 == sizeof(reply) ? CLIENT_PARSE_DONE : CLIENT_OK));
                reply[i] = 0xdd;
                if (i + 1 < sizeof(reply)) {
                    assert_pages(cli, false);
                }
            }
        }
        assert(host.callbacks == 1 && host.result == CLIENT_PARSE_DONE);
        if (scenario == 4) {
            // Lost acknowledgement replies can cause a later repeat of the same IDs.
            return_pending(cli);
            id = start(cli);
            client_poll(cli);
            respond(cli, id);
            assert(host.callbacks == 2 && host.result == CLIENT_PARSE_DONE);
        }
        teardown(cli, id);
    }
}

static void failed_batches(void) {
    for (int scenario = 0; scenario < 11; scenario++) {
        struct Client* cli = setup();
        host.reject = scenario >= 8 ? scenario - 7 : 0;
        ContextID id = start(cli);
        client_poll(cli);
        if (scenario < 8) {
            uint8_t reply[HASH_BATCH_RESPONSE_SIZE + 1] = {0};
            size_t size = marshal_hash_batch_response(reply, REQUEST_VOUCHER_INBOX_ACK,
                                                     HASH_BATCH_APPLIED);
            if (scenario == 0) {
                reply[5] = HASH_BATCH_REJECTED;
            } else if (scenario == 1) {
                reply[1] = 2;
            } else if (scenario == 2) {
                reply[3] = REQUEST_REVOKE_PERMISSIONS;
            } else if (scenario == 3) {
                reply[5] = 99;
            } else if (scenario == 4) {
                size++;
            } else if (scenario == 5) {
                assert(test_parse_response(cli, id, reply, 3) == CLIENT_OK);
            }
            if (scenario == 5 || scenario == 6) {
                assert(client_cancel_request(cli, id) == CLIENT_OK);
            } else if (scenario == 7) {
                assert(client_request_failed(cli, id) == CLIENT_ERR);
            } else {
                assert(test_parse_response(cli, id, reply, size) ==
                       (scenario == 0 ? CLIENT_DENIED : CLIENT_ERR));
            }
        }
        assert(host.callbacks == 1 && host.result == (scenario == 0 ? CLIENT_DENIED : CLIENT_ERR));
        assert_pages(cli, false);
        return_pending(cli);
        host.reject = 0;
        id = start(cli);
        client_poll(cli);
        respond(cli, id);
        assert(host.callbacks == 2 && host.result == CLIENT_PARSE_DONE);
        teardown(cli, id);
    }
}

static void invalid_inputs(void) {
    struct Client* cli = setup();
    ContextID id = 77;
    assert(voucher_inbox_acknowledge(NULL, host.hashes, 3, completed, &host, &id) == CLIENT_ERR);
    assert(voucher_inbox_acknowledge(cli, NULL, 3, completed, &host, &id) == CLIENT_ERR);
    assert(voucher_inbox_acknowledge(cli, host.hashes, 0, completed, &host, &id) == CLIENT_ERR);
    assert(voucher_inbox_acknowledge(cli, host.hashes, UINT32_MAX, completed, &host, &id)
           == CLIENT_ERR);
    assert(voucher_inbox_acknowledge(cli, host.hashes, 3, NULL, &host, &id) == CLIENT_ERR);
    assert(voucher_inbox_acknowledge(cli, host.hashes, 3, completed, &host, NULL) == CLIENT_ERR);
    cli->logged_in = false;
    assert(voucher_inbox_acknowledge(cli, host.hashes, 3, completed, &host, &id) == CLIENT_ERR);
    cli->logged_in = true;
    assert(id == 77 && !host.callbacks && !host.writes && !cli->voucher_inbox.request);
    assert_pages(cli, false);
    id = start(cli);
    assert(client_cancel_request(cli, id) == CLIENT_OK);
    assert(host.callbacks == 1 && host.result == CLIENT_ERR);
    teardown(cli, id);
}

int main(void) {
    acknowledged_batches();
    failed_batches();
    invalid_inputs();
    return 0;
}
