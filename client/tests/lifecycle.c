/*
 * Copyright (c) 2026 Jolsho
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#undef malloc
#undef calloc
#include "response_test.h"
#include "client.h"
#include "networking/context.h"
#include "networking/dispatch.h"
#include "blob/blob_transfer.h"
#include "blob/blob_get.h"
#include "sz_common/hash.h"
#include <assert.h>
#include <stdlib.h>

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

int request_write(struct Client* cli, ContextID id, struct Buffer* buff) {
    (void)cli; (void)id; (void)buff;
    assert(!"Lifecycle tests do not send requests");
    return CLIENT_OK;
}

static size_t allocation_count, fail_at;

void* client_test_malloc(size_t size)
{
    return ++allocation_count == fail_at ? NULL : malloc(size);
}

void* client_test_calloc(size_t count, size_t size)
{
    return ++allocation_count == fail_at ? NULL : calloc(count, size);
}

static void test_setup_and_allocation_failures(void)
{
    struct Client* cli = init_client(1024);
    assert(cli);
    size_t allocations = allocation_count;
    assert(cli->fs.cache.budget == 1024);
    assert(!cli->feeds.items && !cli->feeds.directory.entries && !cli->feeds.directory.size);
    assert(cli->blob_store.table.nodes && cli->net.recv_buffers && cli->net.send_buffers);
    assert(cli->wrld.bvh.root == BVH_NULL && !cli->wrld.bvh.nodes);
    assert(cli->wrld.focused == ENTITY_ID_INVALID);
    KeyPair empty_keys = {0};
    assert(memcmp(&cli->keys, &empty_keys, sizeof(empty_keys)) == 0);
    // Client shutdown owns all loaded pages, including their package keys.
    FeedDirectory directory = {.entries = calloc(2, sizeof(FeedDirectoryEntry)), .size = 2};
    assert(directory.entries);
    directory.entries[1].id.b[0] = 1;
    assert(feed_collection_load(&cli->feeds, &directory) == FEED_DIRECTORY_OK);
    for (size_t i = 0; i < cli->feeds.directory.size; i++) {
        FeedPage page = {0};
        assert(feed_page_init(&page, i + 7) == FEED_PAGE_OK);
        uint8_t post[POST_SIZE] = {0};
        uint32_t blobs = 1;
        memset(post + POST_PACKAGE_KEY_OFFSET, 0xaa, KEY_SIZE);
        memcpy(post + POST_BLOB_COUNT_OFFSET, &blobs, sizeof(blobs));
        assert(feed_page_append_posts(&page, post, sizeof(post)) == FEED_PAGE_OK);
        assert(feed_store_page(&cli->feeds.items[i], &page) == FEED_PAGE_OK);
    }
    cli->contacts.contacts = calloc(1, sizeof(Contact));
    assert(cli->contacts.contacts);
    cli->contacts.size = 1;
    cli->contacts.contacts[0].name = malloc(4);
    cli->contacts.contacts[0].issued_feed_permission_hashes = malloc(sizeof(HashT));
    assert(cli->contacts.contacts[0].name && cli->contacts.contacts[0].issued_feed_permission_hashes);
    memcpy(cli->contacts.contacts[0].name, "Bob", 4);
    cli->contacts.contacts[0].name_size = 3;
    cli->contacts.contacts[0].issued_feed_permission_count = 1;
    destroy_client(cli);
    destroy_client(NULL);
    for (size_t failed = 1; failed <= allocations; failed++) {
        allocation_count = 0;
        fail_at = failed;
        assert(init_client(0) == NULL);
    }
    fail_at = 0;
    cli = init_client(0);
    assert(cli);
    destroy_client(cli);
}

static void test_public_client_blob_flow(void)
{
    struct Client* cli = init_client(0);
    assert(cli);
    ContextID id = networker_new_context(&cli->net);
    assert(id == 1);
    cli->net.states[id].handler_id = HANDLER_ID_USER_DATA;
    assert(test_parse_response(cli, id, NULL, 0) == CLIENT_ERR);
    cli->net.states[id].handler_id = HANDLER_ID_CAP;
    assert(test_parse_response(cli, id, NULL, 0) == CLIENT_ERR);
    cli->net.states[id].handler_id = HANDLER_ID_BLOB;
    cli->net.states[id].context = calloc(1, sizeof(BlobTransfer));
    assert(cli->net.states[id].context);

    const uint8_t payload[] = {1, 2, 3, 4, 5, 6, 7};
    Hasher hasher = new_hasher();
    hash_update(&hasher, payload, sizeof(payload));
    HashT hash = hash_finalize(&hasher);
    uint64_t total = sizeof(payload);
    uint8_t first[HASH_SIZE + sizeof(total) + 3];
    memcpy(first, hash.b, HASH_SIZE);
    memcpy(first + HASH_SIZE, &total, sizeof(total));
    memcpy(first + HASH_SIZE + sizeof(total), payload, 3);
    assert(test_parse_response(cli, id, first, sizeof(first)) == CLIENT_OK);
    uint8_t last[HASH_SIZE + 4];
    memcpy(last, hash.b, HASH_SIZE);
    memcpy(last + HASH_SIZE, payload + 3, 4);
    assert(test_parse_response(cli, id, last, sizeof(last)) == CLIENT_PARSE_DONE);
    uint8_t result[sizeof(payload)];
    uint64_t size = sizeof(result);
    assert(store_copy_from_item(&cli->blob_store, &hash, 0, result, &size) == STORE_DONE);
    assert(memcmp(result, payload, sizeof(payload)) == 0);
    assert(cli->net.states[id].state == CON_DEAD);

    /* Leave a second assembly and both network buffers owned by the client at shutdown. */
    id = networker_new_context(&cli->net);
    assert(valid_id(id));
    cli->net.states[id].handler_id = HANDLER_ID_BLOB;
    cli->net.states[id].context = calloc(1, sizeof(BlobTransfer));
    assert(cli->net.states[id].context);
    hash.b[0] ^= 1;
    memcpy(first, hash.b, HASH_SIZE);
    assert(test_parse_response(cli, id, first, sizeof(first)) == CLIENT_OK);
    size_t capacity = 256;
    cli->net.recv_buffers[id].b = buffer_pool_pop(&cli->pool, &capacity);
    cli->net.recv_buffers[id].cap = capacity;
    cli->net.send_buffers[id].b = buffer_pool_pop(&cli->pool, &capacity);
    cli->net.send_buffers[id].cap = capacity;
    assert(cli->net.recv_buffers[id].b && cli->net.send_buffers[id].b);
    destroy_client(cli);
}

static void test_operation_allocation_failures(void) {
    struct Client* cli = init_client(0);
    assert(cli);
    ContextID id = 0;
    Key owner = {{1}};
    HashT label = {{2}};

    allocation_count = 0;
    fail_at = 1;
    assert(client_login(cli, "alice", (const uint8_t*)"password", 8, &id) == CLIENT_ERR);
    assert(!cli->login_id && cli->net.free_head == 1);
    assert(!cli->net.states[1].context);

    allocation_count = 0;
    assert(blob_get(cli, &owner, &label, &id) == CLIENT_ERR);
    assert(cli->net.free_head == 1 && !cli->net.states[1].context);
    fail_at = 0;
    destroy_client(cli);
}

int main(void)
{
    test_setup_and_allocation_failures();
    test_public_client_blob_flow();
    test_operation_allocation_failures();
    return 0;
}
