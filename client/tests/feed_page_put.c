/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "client.h"
#include "feed/feed_page_requests.h"
#include "networking/context.h"
#include "feed/feed_page_codec.h"
#include "crypto/encrypted_blob.h"
#include "sz_common/hash.h"
#include <assert.h>
#include <sodium.h>
#include <stdlib.h>

static const HashT feed_id = {{0x42}};

static struct {
    Request request;
    Buffer* pending;
    uint8_t plaintext[FEED_PAGE_MAX_SIZE];
    uint8_t ciphertext[FEED_PAGE_MAX_SIZE + 128];
    size_t plaintext_size, received, writes, aborts;
    int fail, response;
    bool immediate;
} host;
static HashT label;

int request_begin(struct Client* cli, ContextID id) {
    (void)cli;
    (void)id;
    return host.fail == 1 ? CLIENT_ERR : CLIENT_OK;
}

int request_write(struct Client* cli, ContextID id, Buffer* buffer) {
    host.writes++;
    assert(!host.pending);
    if ((host.writes == 1 && host.fail == 2) ||
        (host.writes == 2 && host.fail == 3)) {
        return CLIENT_ERR;
    }

    if (host.writes == 1) {
        assert(parse_request(&host.request, buffer->b, buffer->size) == 0);
        assert(host.request.kind == REQUEST_BLOB_PUT &&
               verify_blob_request_signature(&host.request));
        assert(hash_is_equal(&host.request.data.blob.label, &label));
        assert(memcmp(host.request.data.blob.owner.b, cli->keys.pub.b, KEY_SIZE) == 0);
        assert(host.request.data.blob.ciphertext_size == encrypted_blob_size(host.plaintext_size));
    } else {
        assert(host.received + buffer->size <= sizeof(host.ciphertext));
        memcpy(host.ciphertext + host.received, buffer->b, buffer->size);
        host.received += buffer->size;
    }
    if (host.immediate) {
        client_return_buffer(cli, buffer);
    } else {
        host.pending = buffer;
    }
    (void)id;
    return CLIENT_OK;
}

static int reply(struct Client* cli, ContextID id) {
    uint8_t bytes[BLOB_PUT_RESPONSE_SIZE];
    marshal_blob_put_response(bytes, host.fail == 5 ? BLOB_PUT_REJECTED : BLOB_PUT_STORED);
    if (host.fail == 6) {
        bytes[3] = REQUEST_BLOB_GET;
    }
    uint64_t consumed;
    return client_parse_response(cli, id, bytes, sizeof(bytes), &consumed);
}

int request_end(struct Client* cli, ContextID id) {
    assert(host.received == host.request.data.blob.ciphertext_size);
    Hasher hasher = new_hasher();
    hash_update(&hasher, host.ciphertext, host.received);
    HashT hash = hash_finalize(&hasher);
    assert(hash_is_equal(&hash, &host.request.data.blob.ciphertext_hash));

    BlobCrypt crypt = {0};
    assert(decrypt_blob_header(
        &crypt, host.ciphertext, ENCRYPTED_BLOB_HEADER_SIZE, &cli->account.data_key
    ) == 0);
    Buffer chunk = {
        host.ciphertext + ENCRYPTED_BLOB_HEADER_SIZE,
        sizeof(host.ciphertext) - ENCRYPTED_BLOB_HEADER_SIZE,
        (uint32_t)(host.received - ENCRYPTED_BLOB_HEADER_SIZE),
    };
    assert(decrypt_blob_chunk(&crypt, &chunk, true) == 0);
    assert(chunk.size == host.plaintext_size);
    assert(memcmp(chunk.b, host.plaintext, chunk.size) == 0);
    FeedPage page = {0};
    assert(parse_feed_page(&page, chunk.b, chunk.size, &feed_id) == FEED_PAGE_OK);
    assert(page.page_number == 8);
    feed_page_destroy(&page);

    if (host.fail == 4) {
        return CLIENT_ERR;
    }
    if (host.immediate) {
        host.response = reply(cli, id);
    }
    return CLIENT_OK;
}

void request_abort(struct Client* cli, ContextID id) {
    (void)cli;
    (void)id;
    host.aborts++;
}

static void return_buffer(struct Client* cli) {
    Buffer* buffer = host.pending;
    host.pending = NULL;
    client_return_buffer(cli, buffer);
}

static struct Client* setup(size_t count, ContextID* id) {
    memset(&host, 0, sizeof(host));
    struct Client* cli = init_client(0);
    assert(cli);
    uint8_t seed[32] = {6};
    assert(crypto_sign_seed_keypair(cli->keys.pub.b, cli->keys.priv.b, seed) == 0);
    cli->account.data_key = (Key){{17}};
    cli->logged_in = true;

    FeedPage page = {0};
    assert(feed_page_init(&page, 8) == FEED_PAGE_OK);
    if (count) {
        uint8_t* posts = calloc(count, POST_SIZE);
        assert(posts);
        for (size_t i = 0; i < count; i++) {
            int64_t timestamp = 12345 + i;
            uint32_t blobs = 2;
            memcpy(posts + i * POST_SIZE + POST_CREATED_AT_OFFSET, &timestamp, sizeof(timestamp));
            memcpy(posts + i * POST_SIZE + POST_BLOB_COUNT_OFFSET, &blobs, sizeof(blobs));
        }
        assert(feed_page_append_posts(&page, posts, count * POST_SIZE) == FEED_PAGE_OK);
        free(posts);
    }
    assert(marshal_feed_page(
        host.plaintext, sizeof(host.plaintext), &host.plaintext_size, &page, &feed_id
    ) == FEED_PAGE_OK);
    assert(feed_page_put(cli, &feed_id, &page, id) == CLIENT_OK);
    feed_page_destroy(&page); // Upload owns a snapshot, never this page's bytes.
    assert(!host.writes);
    return cli;
}

static void assert_released(struct Client* cli, ContextID id) {
    assert(cli->net.states[id].state == CON_DEAD);
    for (size_t i = 0; i < BUFFER_BUCKETS; i++) {
        assert(cli->pool.buckets[i].available == cli->pool.buckets[i].capacity);
    }
    destroy_client(cli);
}

static void successful(size_t count, bool immediate) {
    ContextID id;
    struct Client* cli = setup(count, &id);
    host.immediate = immediate;
    // A full page's encrypted bytes can cross the 64 KiB transport-write boundary.
    for (size_t turns = 0; cli->net.states[id].state == CON_SENDING; turns++) {
        assert(turns < 4);
        if (host.pending) {
            return_buffer(cli);
        }
        client_poll(cli);
    }
    assert(host.writes == 1 + (host.received + 65535) / 65536);
    if (!immediate) {
        assert(reply(cli, id) == CLIENT_PARSE_DONE);
        assert(cli->net.states[id].state == CON_CLOSING && !cli->net.states[id].context);
        assert(host.pending->b); // Operation cleanup leaves the host's pooled copy intact.
        return_buffer(cli);
    } else {
        assert(host.response == CLIENT_PARSE_DONE);
    }
    assert_released(cli, id);
}

static void failed(void) {
    for (int failure = 1; failure <= 6; failure++) {
        ContextID id;
        struct Client* cli = setup(3, &id);
        host.fail = failure;
        host.immediate = true;
        client_poll(cli);
        client_poll(cli);
        if (failure >= 5) {
            assert(host.response == CLIENT_ERR);
        }
        assert_released(cli, id);
    }

    for (size_t sent = 0; sent <= 2; sent++) {
        ContextID id;
        struct Client* cli = setup(3, &id);
        for (size_t i = 0; i < sent; i++) {
            if (host.pending) {
                return_buffer(cli);
            }
            client_poll(cli);
        }
        assert(client_cancel_request(cli, id) == CLIENT_OK);
        if (host.pending) {
            assert(host.pending->b);
            return_buffer(cli);
        }
        assert_released(cli, id);
    }
}

static void rejected_start(void) {
    ContextID id;
    struct Client* cli = setup(0, &id);
    assert(client_cancel_request(cli, id) == CLIENT_OK);
    FeedPage page = {0};
    assert(feed_page_init(&page, 9) == FEED_PAGE_OK);
    id = 0;
    cli->logged_in = false;
    assert(feed_page_put(cli, &feed_id, &page, &id) == CLIENT_ERR);
    cli->logged_in = true;

    // Marshaling failure must release the temporary pooled allocation.
    FeedPage invalid = {.size = 1, .cap = 1};
    assert(feed_page_put(cli, &feed_id, &invalid, &id) == CLIENT_ERR);

    ContextID reserved[MAX_CONNS];
    size_t count = 0;
    for (;;) {
        ContextID next = networker_new_context(&cli->net);
        if (!valid_id(next)) {
            break;
        }
        reserved[count++] = next;
    }
    // Encryption succeeds, but a full networker cannot accept ownership of its result.
    assert(feed_page_put(cli, &feed_id, &page, &id) == CLIENT_CONN_BUSY);
    assert(!id && !host.writes);
    for (size_t i = 0; i < count; i++) {
        networker_close_context(&cli->net, reserved[i]);
    }
    feed_page_destroy(&page);
    for (size_t i = 0; i < BUFFER_BUCKETS; i++) {
        assert(cli->pool.buckets[i].available == cli->pool.buckets[i].capacity);
    }
    destroy_client(cli);
}

static void label_conventions(void) {
    // An independent byte sequence fixes the namespace, absence of NUL, and byte order.
    const uint8_t encoded[] = {
        's', 'z', '/', 'f', 'e', 'e', 'd', '-', 'p', 'a', 'g', 'e',
        // Fixed-size feed identity, followed by the big-endian page number.
        0x42, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        1, 2, 3, 4, 5, 6, 7, 8
    };
    Hasher hasher = new_hasher();
    hash_update(&hasher, encoded, sizeof(encoded));
    HashT expected = hash_finalize(&hasher), actual;
    feed_page_label(&actual, &feed_id, UINT64_C(0x0102030405060708));
    assert(hash_is_equal(&actual, &expected));

    HashT first, last, repeated;
    feed_page_label(&first, &feed_id, 0);
    feed_page_label(&last, &feed_id, UINT64_MAX);
    feed_page_label(&repeated, &feed_id, UINT64_MAX);
    assert(!hash_is_equal(&first, &last));
    assert(hash_is_equal(&last, &repeated));

    // The same numbered page in another feed must address a different storage slot.
    HashT other_feed = {{0x43}}, other_label;
    feed_page_label(&other_label, &other_feed, UINT64_MAX);
    assert(!hash_is_equal(&last, &other_label));

    Key a = {{1}}, b = {{2}};
    HashT locator_a, locator_b;
    blob_locator(&locator_a, &actual, &a);
    blob_locator(&locator_b, &actual, &b);
    assert(!hash_is_equal(&locator_a, &locator_b));
}

int main(void) {
    label_conventions();
    feed_page_label(&label, &feed_id, 8);
    successful(0, false);
    successful(3, true);
    successful(FEED_PAGE_MAX_POSTS, false);
    failed();
    rejected_start();
    return 0;
}
