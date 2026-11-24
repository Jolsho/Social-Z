/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "response_test.h"
#include "client.h"
#include "feed/feed_post_save.h"
#include "feed/feed_page_requests.h"
#include "feed/feed_page_codec.h"
#include "feed/feed_directory_requests.h"
#include "blob/blob_put.h"
#include "networking/context.h"
#include "sz_common/crypto.h"
#include "sz_common/hash.h"
#include <stdlib.h>
#include <sodium.h>

#undef calloc
void* calloc(size_t count, size_t size);
static bool fail_next_calloc;
void* feed_post_test_calloc(size_t count, size_t size) {
    if (fail_next_calloc) {
        fail_next_calloc = false;
        return NULL;
    }
    return calloc(count, size);
}

typedef struct HostRequest {
    Request request;
    Buffer* held;
    uint8_t* body;
    size_t received;
    bool header, ended;
} HostRequest;

static const HashT feed_id = {{0x42}};
static struct {
    HostRequest requests[MAX_CONNS];
    Buffer source;
    HashT source_hash, directory_label;
    uint8_t post[POST_SIZE];
    size_t gets, pages, directories, callbacks, initial_posts;
    uint64_t target_page;
    int result;
    bool loaded, immediate, reject_begin, destroy_on_ready;
} host;

static int acknowledge(struct Client* cli, ContextID id, bool accepted) {
    uint8_t reply[BLOB_PUT_RESPONSE_SIZE];
    marshal_blob_put_response(reply, accepted ? BLOB_PUT_STORED : BLOB_PUT_REJECTED);
    // ACKs may be split independently of response or outgoing write boundaries.
    for (size_t i = 0; i < sizeof(reply); i++) {
        int result = test_parse_response(cli, id, reply + i, 1);
        assert(result == (i + 1 < sizeof(reply) ? CLIENT_OK :
                         accepted ? CLIENT_PARSE_DONE : CLIENT_ERR));
    }
    return accepted ? CLIENT_PARSE_DONE : CLIENT_ERR;
}

static int deliver_page(struct Client* cli, ContextID id, size_t fragment) {
    for (size_t offset = 0; offset < host.source.size;) {
        size_t take = host.source.size - offset;
        if (take > fragment) {
            take = fragment;
        }
        size_t prefix = offset ? 0 : BLOB_GET_HEADER_SIZE;
        uint8_t* slice = malloc(prefix + take);
        assert(slice);
        if (prefix) {
            marshal_blob_get_header(slice, &host.source_hash, host.source.size);
        }
        memcpy(slice + prefix, host.source.b + offset, take);
        int result = test_parse_response(cli, id, slice, prefix + take);
        memset(slice, 0xdd, prefix + take); // The operation cannot borrow response slices.
        free(slice);
        offset += take;
        if (result != CLIENT_OK) {
            return result;
        }
    }
    assert(0 && "complete page was not recognized");
    return CLIENT_ERR;
}

int request_begin(struct Client* cli, ContextID id) {
    (void)cli;
    HostRequest* request = &host.requests[id];
    assert(!request->held);
    free(request->body);
    *request = (HostRequest){0};
    return host.reject_begin ? CLIENT_ERR : CLIENT_OK;
}

int request_write(struct Client* cli, ContextID id, Buffer* buffer) {
    HostRequest* request = &host.requests[id];
    assert(!request->held && buffer == &cli->net.send_buffers[id]);
    if (!request->header) {
        assert(parse_request(&request->request, buffer->b, buffer->size) == 0);
        BlobRequest* blob = &request->request.data.blob;
        assert(memcmp(blob->owner.b, cli->keys.pub.b, KEY_SIZE) == 0);
        HashT page_label;
        if (request->request.kind == REQUEST_BLOB_GET) {
            feed_page_label(&page_label, &feed_id, 8);
            assert(hash_is_equal(&blob->label, &page_label));
            host.gets++;
        } else {
            assert(request->request.kind == REQUEST_BLOB_PUT &&
                   verify_blob_request_signature(&request->request));
            feed_page_label(&page_label, &feed_id, host.target_page);
            if (hash_is_equal(&blob->label, &host.directory_label)) {
                host.directories++;
            } else {
                assert(hash_is_equal(&blob->label, &page_label)); // Never PUT a package.
                host.pages++;
            }
            request->body = malloc(blob->ciphertext_size);
            assert(request->body);
        }
        request->header = true;
    } else {
        size_t size = request->request.data.blob.ciphertext_size;
        assert(buffer->size <= size - request->received);
        memcpy(request->body + request->received, buffer->b, buffer->size);
        request->received += buffer->size;
    }
    if (host.immediate) {
        client_return_buffer(cli, buffer);
    } else {
        request->held = buffer;
    }
    return CLIENT_OK;
}

int request_end(struct Client* cli, ContextID id) {
    HostRequest* request = &host.requests[id];
    request->ended = true;
    if (request->request.kind == REQUEST_BLOB_GET) {
        if (host.immediate) {
            assert(deliver_page(cli, id, 17) == CLIENT_PARSE_DONE);
        }
        return CLIENT_OK;
    }

    BlobRequest* blob = &request->request.data.blob;
    assert(request->received == blob->ciphertext_size);
    Hasher hasher = new_hasher();
    hash_update(&hasher, request->body, request->received);
    HashT hash = hash_finalize(&hasher);
    assert(hash_is_equal(&hash, &blob->ciphertext_hash));

    uint8_t* copy = malloc(request->received);
    assert(copy);
    memcpy(copy, request->body, request->received);
    BlobCrypt crypto = {0};
    assert(decrypt_blob_header(&crypto, copy, ENCRYPTED_BLOB_HEADER_SIZE, &cli->account.data_key) == 0);
    Buffer plaintext = {copy + ENCRYPTED_BLOB_HEADER_SIZE,
        (uint32_t)(request->received - ENCRYPTED_BLOB_HEADER_SIZE),
        (uint32_t)(request->received - ENCRYPTED_BLOB_HEADER_SIZE)};
    assert(decrypt_blob_chunk(&crypto, &plaintext, true) == 0);
    if (hash_is_equal(&blob->label, &host.directory_label)) {
        FeedDirectory directory = {0};
        assert(parse_feed_directory(&directory, plaintext.b, plaintext.size) == FEED_DIRECTORY_OK);
        assert(directory.size == 2 && directory.entries[0].current_page_number == 9);
        assert(directory.entries[1].current_page_number == 8);
        feed_directory_destroy(&directory);
    } else {
        FeedPage page = {0};
        assert(parse_feed_page(&page, plaintext.b, plaintext.size, &feed_id) == FEED_PAGE_OK);
        assert(page.page_number == host.target_page);
        assert(page.size == (host.target_page == 9 ? 1 : host.initial_posts + 1));
        const uint8_t* appended = page.posts + (page.size - 1) * POST_SIZE;
        assert(memcmp(appended, host.post, POST_NUMBER_OFFSET) == 0);
        assert(memcmp(appended + POST_PACKAGE_LABEL_OFFSET,
                      host.post + POST_PACKAGE_LABEL_OFFSET, HASH_SIZE) == 0);
        assert(post_get_number(appended) == host.initial_posts);
        assert(page.next_post_number == host.initial_posts + 1);
        feed_page_destroy(&page);
    }
    sodium_memzero(copy, request->received);
    free(copy);
    if (host.immediate) {
        acknowledge(cli, id, true);
    }
    return CLIENT_OK;
}

void request_abort(struct Client* cli, ContextID id) {
    (void)cli;
    (void)id;
}

static void return_buffer(struct Client* cli, ContextID id) {
    if (host.requests[id].held) {
        Buffer* buffer = host.requests[id].held;
        host.requests[id].held = NULL;
        client_return_buffer(cli, buffer);
    }
}

static void saved(struct Client* cli, FeedPostSave* save, int result, void* context) {
    assert(context == &host && !save->request);
    host.callbacks++;
    host.result = result;
    if (host.destroy_on_ready) {
        feed_post_save_destroy(cli, save);
    }
}

static void set_source_page(struct Client* cli, const FeedPage* page, const HashT* id) {
    free(host.source.b);
    size_t size = FEED_PAGE_HEADER_SIZE + page->size * POST_SIZE;
    host.source.cap = (uint32_t)encrypted_blob_size(size);
    host.source.b = malloc(host.source.cap);
    assert(host.source.b);
    assert(marshal_feed_page(host.source.b, host.source.cap, &size, page, id) == FEED_PAGE_OK);
    host.source.size = (uint32_t)size;
    assert(blob_encrypt_in_place(&host.source, &cli->account.data_key, &host.source_hash) == CLIENT_OK);
}

static struct Client* setup(bool loaded, bool full, bool duplicate) {
    memset(&host, 0, sizeof(host));
    host.loaded = loaded;
    host.initial_posts = full ? FEED_PAGE_MAX_POSTS : 1;
    host.target_page = full && !duplicate ? 9 : 8;
    feed_directory_label(&host.directory_label);
    memset(host.post, 33, POST_SIZE);
    host.post[POST_PACKAGE_HASH_OFFSET] = 44;
    struct Client* cli = init_client(0);
    assert(cli && new_keypair(&cli->keys) == 0);
    cli->logged_in = true;
    cli->account.data_key = (Key){{11}};
    FeedDirectory directory = {.entries = calloc(2, sizeof(FeedDirectoryEntry)), .size = 2};
    assert(directory.entries);
    directory.entries[0] = (FeedDirectoryEntry){.id = feed_id, .current_page_number = 8};
    directory.entries[1] = (FeedDirectoryEntry){.id = {{0x43}}, .current_page_number = 8};
    assert(feed_collection_load(&cli->feeds, &directory) == FEED_DIRECTORY_OK);

    FeedPage page = {0};
    assert(feed_page_init(&page, 8) == FEED_PAGE_OK);
    uint8_t existing[POST_SIZE] = {7};
    if (duplicate) {
        memcpy(existing, host.post, POST_SIZE);
        existing[POST_PACKAGE_KEY_OFFSET] ^= 1; // Same delivery, different proposed replacement key.
    }
    for (size_t i = 0; i < host.initial_posts; i++) {
        assert(feed_page_append_new_post(&page, existing) == FEED_PAGE_OK);
    }
    set_source_page(cli, &page, &feed_id);
    if (loaded) {
        assert(feed_store_page(&cli->feeds.items[0], &page) == FEED_PAGE_OK);
    }
    feed_page_destroy(&page);
    return cli;
}

static void drive_request(struct Client* cli, FeedPostSave* save) {
    ContextID id = save->request;
    for (size_t turns = 0; cli->net.states[id].state == CON_SENDING; turns++) {
        assert(turns < 40);
        return_buffer(cli, id);
        client_poll(cli);
    }
    assert(host.requests[id].ended);
}

static void reference_state(struct Client* cli, bool complete, bool duplicate) {
    Feed* feed = &cli->feeds.items[0];
    uint64_t number = complete ? host.target_page : 8;
    assert(feed->current_page_number == number);
    assert(cli->feeds.directory.entries[0].current_page_number == number);
    FeedPage* page = feed_find_page(feed, number);
    if (!complete && !host.loaded) {
        assert(!page && !feed_find_page(feed, 9));
        return;
    }
    assert(page);
    size_t count = complete && !duplicate
        ? host.target_page == 9 ? 1 : host.initial_posts + 1 : host.initial_posts;
    assert(page->size == count);
    assert(page->next_post_number == host.initial_posts + (complete && !duplicate));
    if (complete && !duplicate) {
        const uint8_t* appended = page->posts + (page->size - 1) * POST_SIZE;
        assert(memcmp(appended, host.post, POST_NUMBER_OFFSET) == 0);
        assert(post_get_number(appended) == host.initial_posts);
    }
    if (duplicate) {
        assert(page->posts[POST_PACKAGE_KEY_OFFSET] != host.post[POST_PACKAGE_KEY_OFFSET]);
    }
    if (!complete) {
        assert(!feed_find_page(feed, 9));
    }
}

static void teardown(struct Client* cli, FeedPostSave* save) {
    feed_post_save_destroy(cli, save);
    for (ContextID id = 1; id < MAX_CONNS; id++) {
        return_buffer(cli, id);
        free(host.requests[id].body);
        assert(cli->net.states[id].state == CON_DEAD);
    }
    free(host.source.b);
    destroy_client(cli); // Also releases verified ciphertext cached by the GET decoder.
}

static void successful_save(bool loaded, bool full, bool duplicate, bool immediate) {
    struct Client* cli = setup(loaded, full, duplicate);
    FeedPostSave save = {0};
    uint8_t input[POST_SIZE];
    memcpy(input, host.post, POST_SIZE);
    assert(feed_post_save(cli, &save, &feed_id, input, saved, &host) == CLIENT_OK);
    memset(input, 0xdd, sizeof(input));
    assert(!host.gets && !host.pages && !host.callbacks);
    reference_state(cli, false, duplicate);
    host.immediate = immediate;
    if (immediate) {
        host.destroy_on_ready = true;
        for (size_t turns = 0; save.request; turns++) {
            assert(turns < 40);
            client_poll(cli);
        }
    } else {
        if (!loaded) {
            drive_request(cli, &save);
            assert(deliver_page(cli, save.request, 1) == CLIENT_PARSE_DONE);
            reference_state(cli, false, duplicate);
        }
        if (duplicate) {
            return_buffer(cli, save.request);
            client_poll(cli);
            assert(save.phase == FEED_POST_DONE && save.duplicate);
        } else {
            if (full) {
                drive_request(cli, &save);
                assert(save.phase == FEED_POST_DIRECTORY);
                acknowledge(cli, save.request, true);
                reference_state(cli, false, duplicate);
            }
            drive_request(cli, &save);
            reference_state(cli, false, duplicate);
            assert(save.phase == FEED_POST_PAGE);
            acknowledge(cli, save.request, true);
        }
    }
    assert(host.callbacks == 1 && host.result == CLIENT_PARSE_DONE && !save.request);
    assert(host.gets == !loaded && host.pages == !duplicate);
    assert(host.directories == (size_t)(full && !duplicate));
    assert(!save.ciphertext.b && !save.directory_ciphertext.b);
    reference_state(cli, true, duplicate);
    teardown(cli, &save);
}

static void failed_write_retry(bool full, bool directory_failure, int failure) {
    struct Client* cli = setup(true, full, false);
    FeedPostSave save = {0};
    assert(feed_post_save(cli, &save, &feed_id, host.post, saved, &host) == CLIENT_OK);
    drive_request(cli, &save);
    if (full && !directory_failure) {
        acknowledge(cli, save.request, true);
        drive_request(cli, &save);
    }
    ContextID old_id = save.request;
    HostRequest* old = &host.requests[old_id];
    size_t size = old->received;
    uint8_t* bytes = malloc(size);
    assert(bytes);
    memcpy(bytes, old->body, size);
    uint8_t request[BLOB_PUT_REQUEST_SIZE], retried[BLOB_PUT_REQUEST_SIZE];
    marshal_blob_request(request, &old->request);
    if (failure == 0) {
        acknowledge(cli, old_id, false);
    } else if (failure == 1) {
        assert(client_request_failed(cli, old_id) == CLIENT_ERR);
    } else {
        assert(feed_post_save_cancel(cli, &save) == CLIENT_OK);
    }
    assert(host.callbacks == 1 && host.result == CLIENT_ERR && !save.request);
    assert(old->held && cli->net.states[old_id].state == CON_CLOSING);
    reference_state(cli, false, false);

    assert(feed_post_save_retry(cli, &save) == CLIENT_OK);
    assert(save.request != old_id); // Host still owns the old context's send copy.
    drive_request(cli, &save);
    HostRequest* next = &host.requests[save.request];
    marshal_blob_request(retried, &next->request);
    assert(next->received == size && memcmp(next->body, bytes, size) == 0);
    assert(memcmp(request, retried, sizeof(request)) == 0);
    free(bytes);
    acknowledge(cli, save.request, true);
    if (directory_failure) {
        drive_request(cli, &save);
        acknowledge(cli, save.request, true);
    }
    assert(host.callbacks == 2 && host.result == CLIENT_PARSE_DONE);
    assert(host.directories == (size_t)full + (size_t)directory_failure);
    assert(host.pages == (size_t)(directory_failure ? 1 : 2));
    reference_state(cli, true, false);
    teardown(cli, &save);
}

static void failed_load_retry(int failure) {
    struct Client* cli = setup(false, false, false);
    FeedPage source = {0};
    if (failure == 4 || failure == 5) {
        assert(feed_page_init(&source, failure == 4 ? 9 : 8) == FEED_PAGE_OK);
        uint8_t existing[POST_SIZE] = {7};
        assert(feed_page_append_new_post(&source, existing) == FEED_PAGE_OK);
        HashT wrong_feed = {{0x43}};
        set_source_page(cli, &source, failure == 4 ? &feed_id : &wrong_feed);
    }
    FeedPostSave save = {0};
    assert(feed_post_save(cli, &save, &feed_id, host.post, saved, &host) == CLIENT_OK);
    drive_request(cli, &save);
    ContextID id = save.request;
    if (failure == 0 || failure == 6) {
        uint8_t reply[BLOB_GET_RESPONSE_SIZE];
        marshal_blob_get_response(reply, failure == 0 ? BLOB_GET_NOT_FOUND : BLOB_GET_PENDING);
        assert(test_parse_response(cli, id, reply, sizeof(reply)) ==
               (failure == 0 ? CLIENT_NOT_FOUND : CLIENT_PENDING));
    } else if (failure == 1) {
        host.source_hash.b[0] ^= 1;
        assert(deliver_page(cli, id, 17) == CLIENT_ERR);
        host.source_hash.b[0] ^= 1;
    } else if (failure == 2) {
        uint8_t prefix[BLOB_GET_HEADER_SIZE];
        uint64_t size = encrypted_blob_size(FEED_PAGE_MAX_SIZE) + 1;
        marshal_blob_get_header(prefix, &host.source_hash, size);
        assert(test_parse_response(cli, id, prefix, sizeof(prefix)) == CLIENT_ERR);
    } else if (failure == 3) {
        uint8_t prefix[BLOB_GET_HEADER_SIZE + 1];
        uint64_t size = host.source.size;
        marshal_blob_get_header(prefix, &host.source_hash, size);
        prefix[sizeof(prefix) - 1] = host.source.b[0];
        assert(test_parse_response(cli, id, prefix, sizeof(prefix)) == CLIENT_OK);
        assert(feed_post_save_cancel(cli, &save) == CLIENT_OK);
    } else {
        assert(deliver_page(cli, id, 17) == CLIENT_ERR);
        source.page_number = 8;
        set_source_page(cli, &source, &feed_id);
        feed_page_destroy(&source);
    }
    int expected = failure == 0 ? CLIENT_NOT_FOUND : failure == 6 ? CLIENT_PENDING : CLIENT_ERR;
    assert(host.callbacks == 1 && host.result == expected);
    assert(!host.pages && !host.directories && save.phase == FEED_POST_LOAD);
    reference_state(cli, false, false);
    assert(feed_post_save_retry(cli, &save) == CLIENT_OK);
    drive_request(cli, &save);
    assert(deliver_page(cli, save.request, 17) == CLIENT_PARSE_DONE);
    drive_request(cli, &save);
    acknowledge(cli, save.request, true);
    assert(host.callbacks == 2 && host.result == CLIENT_PARSE_DONE && host.gets == 2);
    reference_state(cli, true, false);
    teardown(cli, &save);
}

static void older_page_and_distinct_delivery(void) {
    for (int same_ciphertext = 0; same_ciphertext < 2; same_ciphertext++) {
        struct Client* cli = setup(true, false, false);
        FeedPage older = {0};
        assert(feed_page_init(&older, 7) == FEED_PAGE_OK);
        assert(feed_page_append_posts(&older, host.post, POST_SIZE) == FEED_PAGE_OK);
        assert(feed_store_page(&cli->feeds.items[0], &older) == FEED_PAGE_OK);
        if (same_ciphertext) {
            FeedPage* current = feed_find_page(&cli->feeds.items[0], 8);
            memcpy(current->posts, host.post, POST_NUMBER_OFFSET);
        }
        FeedPostSave save = {0};
        assert(feed_post_save(cli, &save, &feed_id, host.post, saved, &host) == CLIENT_OK);
        drive_request(cli, &save);
        acknowledge(cli, save.request, true);
        assert(!save.duplicate && host.pages == 1 && !host.gets);
        assert(feed_find_page(&cli->feeds.items[0], 7)->size == 1);
        reference_state(cli, true, false);
        teardown(cli, &save);
    }
}

static void local_failures_and_bad_ack(void) {
    for (int failure = 0; failure < 4; failure++) {
        struct Client* cli = setup(true, false, false);
        FeedPostSave save = {0};
        assert(feed_post_save(cli, &save, &feed_id, host.post, saved, &host) == CLIENT_OK);
        if (failure == 0) {
            assert(feed_post_save_cancel(cli, &save) == CLIENT_OK);
        } else if (failure == 1) {
            host.reject_begin = true;
            client_poll(cli);
            host.reject_begin = false;
        } else {
            drive_request(cli, &save);
            uint8_t reply[BLOB_PUT_RESPONSE_SIZE + 1];
            marshal_blob_put_response(reply, BLOB_PUT_STORED);
            reply[BLOB_PUT_RESPONSE_SIZE] = 0;
            if (failure == 2) {
                reply[3] = REQUEST_QUEUE_VOUCHERS;
            }
            assert(test_parse_response(cli, save.request, reply,
                                       BLOB_PUT_RESPONSE_SIZE + (failure == 3)) == CLIENT_ERR);
        }
        assert(host.callbacks == 1 && host.result == CLIENT_ERR);
        reference_state(cli, false, false);
        assert(feed_post_save_retry(cli, &save) == CLIENT_OK);
        drive_request(cli, &save);
        acknowledge(cli, save.request, true);
        reference_state(cli, true, false);
        teardown(cli, &save);
    }
}

static void preparation_failures(void) {
    struct Client* cli = setup(true, false, false);
    FeedPostSave save = {0};
    assert(feed_post_save(cli, &save, &feed_id, host.post, saved, &host) == CLIENT_OK);
    fail_next_calloc = true; // The private draft page cannot be allocated.
    client_poll(cli);
    assert(!fail_next_calloc && host.callbacks == 1 && host.result == CLIENT_ERR);
    assert(save.phase == FEED_POST_PREPARE && !host.pages);
    reference_state(cli, false, false);
    assert(feed_post_save_retry(cli, &save) == CLIENT_OK);
    drive_request(cli, &save);
    acknowledge(cli, save.request, true);
    reference_state(cli, true, false);
    teardown(cli, &save);

    cli = setup(true, true, false);
    Feed* feed = &cli->feeds.items[0];
    feed_find_page(feed, 8)->page_number = UINT64_MAX;
    feed->current_page_number = UINT64_MAX;
    cli->feeds.directory.entries[0].current_page_number = UINT64_MAX;
    save = (FeedPostSave){0};
    assert(feed_post_save(cli, &save, &feed_id, host.post, saved, &host) == CLIENT_OK);
    client_poll(cli);
    assert(host.callbacks == 1 && host.result == CLIENT_ERR && !host.pages && !host.directories);
    assert(feed_find_page(feed, UINT64_MAX)->size == FEED_PAGE_MAX_POSTS);
    assert(cli->feeds.directory.entries[0].current_page_number == UINT64_MAX);
    teardown(cli, &save);
}

int main(void) {
    for (int loaded = 0; loaded < 2; loaded++) {
        for (int full = 0; full < 2; full++) {
            for (int duplicate = 0; duplicate < 2; duplicate++) {
                successful_save(loaded, full, duplicate, false);
                successful_save(loaded, full, duplicate, true);
            }
        }
    }
    for (int failure = 0; failure < 3; failure++) {
        failed_write_retry(false, false, failure);
        failed_write_retry(true, false, failure);
        failed_write_retry(true, true, failure);
    }
    for (int failure = 0; failure < 7; failure++) {
        failed_load_retry(failure);
    }
    older_page_and_distinct_delivery();
    local_failures_and_bad_ack();
    preparation_failures();
    return 0;
}
