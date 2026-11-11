/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "response_test.h"
#include "client.h"
#include "feed/feed_page_requests.h"
#include "feed/feed_page_codec.h"
#include "crypto/encrypted_blob.h"
#include "networking/context.h"
#include "sz_common/hash.h"
#include <assert.h>
#include <stdlib.h>

static const HashT feed_id = {{0x42}};

static const Key key = {{1, 2, 3}};
static const Key owner = {{4}};
static HashT requested_labels[MAX_CONNS];
static Buffer* pending[MAX_CONNS];

static void test_load_feed(struct Client* cli, const HashT* id, uint64_t current_page) {
    FeedDirectory directory = {
        .entries = calloc(1, sizeof(FeedDirectoryEntry)),
        .size = 1,
    };
    assert(directory.entries);
    directory.entries[0].id = *id;
    directory.entries[0].current_page_number = current_page;
    assert(feed_collection_load(&cli->feeds, &directory) == FEED_DIRECTORY_OK);
}


int request_begin(struct Client* cli, ContextID id) {
    (void)cli;
    (void)id;
    return CLIENT_OK;
}

int request_end(struct Client* cli, ContextID id) {
    (void)cli;
    (void)id;
    return CLIENT_OK;
}

void request_abort(struct Client* cli, ContextID id) {
    (void)cli;
    (void)id;
}

int request_write(struct Client* cli, ContextID id, struct Buffer* buffer) {
    assert(!pending[id] && buffer == &cli->net.send_buffers[id]);
    assert(cli->net.states[id].context && cli->net.states[id].send_owner == BUFFER_TRANSPORT);
    Request request;
    assert(parse_request(&request, buffer->b, buffer->size) == 0);
    assert(request.kind == REQUEST_BLOB_GET);
    assert(memcmp(request.data.blob.owner.b, owner.b, KEY_SIZE) == 0);
    requested_labels[id] = request.data.blob.label;
    pending[id] = buffer;
    return CLIENT_OK;
}

static Buffer encrypted_feed(
    const HashT* feed_id, uint64_t page_number, bool malformed, bool oversized
) {
    uint8_t* plaintext = calloc(FEED_PAGE_MAX_SIZE + 1, 1);
    assert(plaintext);
    FeedPage page = {0};
    assert(feed_page_init(&page, page_number) == FEED_PAGE_OK);
    uint8_t post[POST_SIZE] = {0xaa};
    assert(feed_page_append_posts(&page, post, sizeof(post)) == FEED_PAGE_OK);
    size_t size;
    assert(marshal_feed_page(plaintext, FEED_PAGE_MAX_SIZE, &size, &page, feed_id) == FEED_PAGE_OK);
    feed_page_destroy(&page);
    if (malformed) {
        plaintext[1] = 2;
    }
    if (oversized) {
        size = FEED_PAGE_MAX_SIZE + 1;
    }

    size_t chunk_size = oversized ? CRYPT_RECORD_MAX : 7;
    size_t count_chunks = (size + chunk_size - 1) / chunk_size;
    Buffer wire = {0};
    wire.cap = ENCRYPTED_BLOB_HEADER_SIZE + size + count_chunks * ENCRYPTED_CHUNK_OVERHEAD;
    wire.b = malloc(wire.cap);
    uint8_t* chunk = malloc(chunk_size + ENCRYPTED_CHUNK_OVERHEAD);
    assert(wire.b && chunk);
    BlobCrypt crypt = {0};
    assert(encrypt_blob_header(&crypt, wire.b, &key) == 0);
    wire.size = ENCRYPTED_BLOB_HEADER_SIZE;
    for (size_t offset = 0; offset < size;) {
        size_t length = size - offset;
        if (length > chunk_size) {
            length = chunk_size;
        }
        memcpy(chunk, plaintext + offset, length);
        Buffer buffer = {chunk, chunk_size + ENCRYPTED_CHUNK_OVERHEAD, length};
        assert(encrypt_blob_chunk(&crypt, &buffer, offset + length == size) == 0);
        memcpy(wire.b + wire.size, chunk, buffer.size);
        wire.size += buffer.size;
        offset += length;
    }
    assert(wire.size == wire.cap);
    free(chunk);
    free(plaintext);
    return wire;
}

static HashT ciphertext_hash(const Buffer* wire) {
    Hasher hasher = new_hasher();
    hash_update(&hasher, wire->b, wire->size);
    return hash_finalize(&hasher);
}

static int reply(struct Client* cli, ContextID id, const Buffer* wire,
    const HashT* hash, size_t offset, size_t length) {
    uint8_t* packet = malloc(HASH_SIZE + sizeof(uint64_t) + length);
    assert(packet);
    memcpy(packet, hash->b, HASH_SIZE);
    size_t prefix = HASH_SIZE;
    if (!offset) {
        uint64_t total = wire->size;
        memcpy(packet + prefix, &total, sizeof(total));
        prefix += sizeof(total);
    }
    memcpy(packet + prefix, wire->b + offset, length);
    int result = test_parse_response(cli, id, packet, prefix + length);
    memset(packet, 0xff, prefix + length);
    free(packet);
    return result;
}

static void return_request(struct Client* cli, ContextID id) {
    assert(!cli->net.states[id].context);
    client_return_buffer(cli, pending[id]);
    pending[id] = NULL;
}

static void successful_load(size_t fragment) {
    Buffer wire = encrypted_feed(&feed_id, 7, false, false);
    HashT hash = ciphertext_hash(&wire);
    struct Client* cli = init_client(0);
    assert(cli);
    test_load_feed(cli, &feed_id, 7);
    cli->feeds.items[0].current_page_number = 7;
    ContextID id;
    assert(feed_page_get(cli, &owner, &key, 7, &cli->feeds.items[0], &id) == CLIENT_OK);
    HashT label;
    feed_page_label(&label, &feed_id, 7);
    assert(hash_is_equal(&label, &requested_labels[id]));
    for (size_t offset = 0; offset < wire.size;) {
        size_t length = wire.size - offset;
        if (length > fragment) {
            length = fragment;
        }
        int result = reply(cli, id, &wire, &hash, offset, length);
        offset += length;
        assert(result == (offset == wire.size ? CLIENT_PARSE_DONE : CLIENT_OK));
        assert(cli->feeds.items[0].size == (offset == wire.size ? 1 : 0));
    }
    FeedPage* page = feed_find_page(&cli->feeds.items[0], 7);
    assert(page && page->size == 1 && page->posts[0] == 0xaa);
    assert(cli->feeds.items[0].current_page_number == 7);
    StoreItem* cached = store_get_item(&cli->blob_store, &hash);
    assert(cached && memcmp(cached->b, wire.b, wire.size) == 0);
    assert(cli->net.states[id].state == CON_CLOSING);
    return_request(cli, id);

    // Loading the cached page replaces its contents without appending a duplicate page.
    assert(feed_page_get(cli, &owner, &key, 7, &cli->feeds.items[0], &id) == CLIENT_OK);
    assert(test_parse_response(cli, id, hash.b, HASH_SIZE) == CLIENT_PARSE_DONE);
    assert(cli->feeds.items[0].size == 1 && feed_find_page(&cli->feeds.items[0], 7)->posts[0] == 0xaa);
    return_request(cli, id);
    destroy_client(cli);
    free(wire.b);
}

static void failed_loads(void) {
    for (size_t failure = 0; failure < 7; failure++) {
        Buffer wire = encrypted_feed(&feed_id, 7, failure == 3, failure == 5);
        HashT hash = ciphertext_hash(&wire);
        struct Client* cli = init_client(0);
        assert(cli);
        test_load_feed(cli, &feed_id, 7);
        FeedPage old = {0};
        assert(feed_page_init(&old, 7) == FEED_PAGE_OK);
        assert(feed_store_page(&cli->feeds.items[0], &old) == FEED_PAGE_OK);
        if (failure == 6) {
            cli->feeds.items[0].id.b[0] = 0x43; // Same page number, wrong feed in the reply.
        }
        Feed before = cli->feeds.items[0];
        uint8_t* old_posts = feed_find_page(&cli->feeds.items[0], 7)->posts;
        Key supplied = key;
        if (failure == 0) {
            supplied.b[0] ^= 1;
        }
        if (failure == 2) {
            hash.b[0] ^= 1;
        }
        ContextID id;
        assert(feed_page_get(cli, &owner, &supplied,
            failure == 1 ? 8 : 7, &cli->feeds.items[0], &id) == CLIENT_OK);
        size_t limit = failure == 4 ? wire.size - 1 : wire.size;
        int result = reply(cli, id, &wire, &hash, 0, limit);
        if (failure == 4) {
            assert(result == CLIENT_OK);
            networker_close_context(&cli->net, id);
            assert(!ht_lookup(&cli->blob_store.table, &hash));
        } else {
            assert(result == CLIENT_ERR);
        }
        assert(memcmp(&cli->feeds.items[0], &before, sizeof(before)) == 0);
        assert(feed_find_page(&cli->feeds.items[0], 7)->posts == old_posts);
        return_request(cli, id);
        destroy_client(cli);
        free(wire.b);
    }
}

static void missing_page(void) {
    for (int scenario = 0; scenario < 6; scenario++) {
        struct Client* cli = init_client(0);
        assert(cli);
        test_load_feed(cli, &feed_id, 7);
        Feed* feed = &cli->feeds.items[0];
        if (scenario != 0) {
            FeedPage page = {0};
            assert(feed_page_init(&page, 7) == FEED_PAGE_OK);
            assert(feed_store_page(feed, &page) == FEED_PAGE_OK);
        }
        Feed before = *feed;
        uint8_t* old_posts = feed->size ? feed->pages[0].posts : NULL;
        ContextID id;
        assert(feed_page_get(cli, &owner, &key, 7, feed, &id) == CLIENT_OK);
        uint8_t response[BLOB_GET_RESPONSE_SIZE];
        marshal_blob_get_response(response, scenario == 5 ? BLOB_GET_PENDING : BLOB_GET_NOT_FOUND);
        if (scenario == 3) {
            Buffer wire = encrypted_feed(&feed_id, 7, false, false);
            HashT hash = ciphertext_hash(&wire);
            assert(reply(cli, id, &wire, &hash, 0, 1) == CLIENT_OK);
            free(wire.b);
        } else if (scenario == 4) {
            response[5] = 99;
        }
        int result = scenario == 2 ? client_request_failed(cli, id)
            : test_parse_response(cli, id, response, sizeof(response));
        if (scenario < 2) {
            assert(result == CLIENT_NOT_FOUND);
        } else if (scenario == 5) {
            assert(result == CLIENT_PENDING);
        } else {
            assert(result < 0 && result != CLIENT_NOT_FOUND && result != CLIENT_PENDING);
        }
        assert(memcmp(feed, &before, sizeof(before)) == 0);
        if (old_posts) {
            assert(feed->pages[0].posts == old_posts);
        }
        assert(!cli->blob_store.table.size);
        return_request(cli, id);
        destroy_client(cli);
    }
}

static void overlapping_loads(bool different_feeds) {
    uint64_t second_number = different_feeds ? 7 : 9;
    Buffer a = encrypted_feed(&feed_id, 7, false, false);

    struct Client* cli = init_client(0);
    assert(cli);
    test_load_feed(cli, &feed_id, 7);
    Feed other = {.id = {{0x43}}};
    Feed* destination = different_feeds ? &other : &cli->feeds.items[0];
    Buffer b = encrypted_feed(&destination->id, second_number, false, false);
    HashT ha = ciphertext_hash(&a), hb = ciphertext_hash(&b);

    ContextID first, second;
    assert(feed_page_get(cli, &owner, &key, 7, &cli->feeds.items[0], &first) == CLIENT_OK);
    assert(feed_page_get(
        cli, &owner, &key, second_number, destination, &second
    ) == CLIENT_OK);
    assert(first != second);
    assert(!hash_is_equal(&requested_labels[first], &requested_labels[second]));
    HashT label;
    feed_page_label(&label, &destination->id, second_number);
    assert(hash_is_equal(&label, &requested_labels[second]));
    assert(reply(cli, first, &a, &ha, 0, 1) == CLIENT_OK);
    assert(reply(cli, second, &b, &hb, 0, 1) == CLIENT_OK);
    assert(reply(cli, second, &b, &hb, 1, b.size - 1) == CLIENT_PARSE_DONE);
    assert(destination->size == 1 && feed_find_page(destination, second_number));
    assert(reply(cli, first, &a, &ha, 1, a.size - 1) == CLIENT_PARSE_DONE);
    assert(cli->feeds.items[0].size == (different_feeds ? 1 : 2));
    assert(feed_find_page(&cli->feeds.items[0], 7));
    return_request(cli, second);
    return_request(cli, first);
    feed_destroy(&other);
    destroy_client(cli);
    free(a.b);
    free(b.b);
}

int main(void) {
    successful_load(1);
    successful_load(4096);
    failed_loads();
    missing_page();
    overlapping_loads(false);
    overlapping_loads(true);
    return 0;
}
