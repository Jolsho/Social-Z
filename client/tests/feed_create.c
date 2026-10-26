/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "response_test.h"
#include "client.h"
#include "feed/feed_create.h"
#include "feed/feed_directory_requests.h"
#include "feed/feed_page_requests.h"
#include "feed/feed_page_codec.h"
#include "crypto/encrypted_blob.h"
#include "networking/context.h"
#include "sz_common/hash.h"
#include <sodium.h>
#include <stdlib.h>

typedef struct Upload {
    Request request;
    Buffer* held;
    uint8_t* bytes;
    size_t received;
    bool header, ended;
} Upload;

static struct {
    FeedCreation* creation;
    Upload uploads[2];
    size_t active, requests[2], callbacks, initial_count;
    int result;
    bool immediate, reject_begin, destroy_on_ready;
} host;

static int respond(struct Client* cli, ContextID id, bool accepted) {
    uint8_t response[BLOB_PUT_RESPONSE_SIZE];
    marshal_blob_put_response(response, accepted ? BLOB_PUT_STORED : BLOB_PUT_REJECTED);
    return test_parse_response(cli, id, response, sizeof(response));
}

int request_begin(struct Client* cli, ContextID id) {
    (void)cli;
    (void)id;
    host.active = host.creation->phase == FEED_CREATE_PAGE ? 0 : 1;
    Upload* upload = &host.uploads[host.active];
    assert(!upload->held);
    free(upload->bytes);
    *upload = (Upload){0};
    host.requests[host.active]++;
    return host.reject_begin ? CLIENT_ERR : CLIENT_OK;
}

int request_write(struct Client* cli, ContextID id, Buffer* buffer) {
    Upload* upload = &host.uploads[host.active];
    assert(!upload->held);
    if (!upload->header) {
        assert(parse_request(&upload->request, buffer->b, buffer->size) == 0);
        assert(upload->request.kind == REQUEST_BLOB_PUT);
        assert(verify_blob_request_signature(&upload->request));
        HashT label;
        if (host.active == 0) {
            feed_page_label(&label, &host.creation->entry.id, 0);
        } else {
            feed_directory_label(&label);
        }
        assert(hash_is_equal(&label, &upload->request.data.blob.label));
        upload->bytes = malloc(upload->request.data.blob.ciphertext_size);
        assert(upload->bytes);
        upload->header = true;
    } else {
        assert(buffer->size <= upload->request.data.blob.ciphertext_size - upload->received);
        memcpy(upload->bytes + upload->received, buffer->b, buffer->size);
        upload->received += buffer->size;
    }
    if (host.immediate) {
        client_return_buffer(cli, buffer);
    } else {
        upload->held = buffer;
    }
    (void)id;
    return CLIENT_OK;
}

int request_end(struct Client* cli, ContextID id) {
    Upload* upload = &host.uploads[host.active];
    assert(upload->received == upload->request.data.blob.ciphertext_size);
    assert(cli->feeds.directory.size == host.initial_count);
    Hasher hasher = new_hasher();
    hash_update(&hasher, upload->bytes, upload->received);
    HashT hash = hash_finalize(&hasher);
    assert(hash_is_equal(&hash, &upload->request.data.blob.ciphertext_hash));

    uint8_t* copy = malloc(upload->received);
    assert(copy);
    memcpy(copy, upload->bytes, upload->received);
    BlobCrypt crypt = {0};
    assert(decrypt_blob_header(
        &crypt, copy, ENCRYPTED_BLOB_HEADER_SIZE, &cli->account.data_key
    ) == 0);
    Buffer plaintext = {
        copy + ENCRYPTED_BLOB_HEADER_SIZE,
        (uint32_t)(upload->received - ENCRYPTED_BLOB_HEADER_SIZE),
        (uint32_t)(upload->received - ENCRYPTED_BLOB_HEADER_SIZE),
    };
    assert(decrypt_blob_chunk(&crypt, &plaintext, true) == 0);
    if (host.active == 0) {
        FeedPage page = {0};
        assert(parse_feed_page(
            &page, plaintext.b, plaintext.size, &host.creation->entry.id
        ) == FEED_PAGE_OK);
        assert(!page.size && !page.page_number);
        feed_page_destroy(&page);
    } else {
        FeedDirectory directory = {0};
        assert(parse_feed_directory(&directory, plaintext.b, plaintext.size) == FEED_DIRECTORY_OK);
        assert(directory.size == host.initial_count + 1);
        FeedDirectoryEntry* entry = &directory.entries[host.creation->index];
        assert(hash_is_equal(&entry->id, &host.creation->entry.id));
        assert(!entry->first_page_number && !entry->current_page_number);
        assert(!entry->first_recipient_page && !entry->current_recipient_page);
        for (size_t i = 0; i < host.initial_count; i++) {
            size_t target = i + (i >= host.creation->index);
            assert(hash_is_equal(&directory.entries[target].id, &cli->feeds.directory.entries[i].id));
            assert(directory.entries[target].first_recipient_page ==
                   cli->feeds.directory.entries[i].first_recipient_page);
            assert(directory.entries[target].current_recipient_page ==
                   cli->feeds.directory.entries[i].current_recipient_page);
        }
        feed_directory_destroy(&directory);
    }
    free(copy);
    upload->ended = true;
    if (host.immediate) {
        assert(respond(cli, id, true) == CLIENT_PARSE_DONE);
    }
    return CLIENT_OK;
}

void request_abort(struct Client* cli, ContextID id) {
    (void)cli;
    (void)id;
}

static void return_buffer(struct Client* cli) {
    for (size_t i = 0; i < 2; i++) {
        if (host.uploads[i].held) {
            Buffer* buffer = host.uploads[i].held;
            host.uploads[i].held = NULL;
            client_return_buffer(cli, buffer);
        }
    }
}

static void created(struct Client* cli, FeedCreation* creation, int result, void* context) {
    assert(context == &host && creation == host.creation);
    host.callbacks++;
    host.result = result;
    if (host.destroy_on_ready) {
        feed_create_destroy(cli, creation);
    }
}

static struct Client* setup(FeedCreation* creation, bool existing) {
    memset(&host, 0, sizeof(host));
    host.creation = creation;
    struct Client* cli = init_client(0);
    assert(cli);
    uint8_t seed[32] = {9};
    assert(crypto_sign_seed_keypair(cli->keys.pub.b, cli->keys.priv.b, seed) == 0);
    cli->logged_in = true;
    cli->account.data_key = (Key){{7}};
    if (existing) {
        FeedDirectory directory = {.entries = calloc(2, sizeof(FeedDirectoryEntry)), .size = 2};
        assert(directory.entries);
        directory.entries[0].first_recipient_page = 1;
        directory.entries[0].current_recipient_page = 3;
        memset(directory.entries[1].id.b, 0xff, HASH_SIZE);
        assert(feed_collection_load(&cli->feeds, &directory) == FEED_DIRECTORY_OK);
        for (size_t i = 0; i < 2; i++) {
            FeedPage page = {0};
            assert(feed_page_init(&page, 0) == FEED_PAGE_OK);
            assert(feed_store_page(&cli->feeds.items[i], &page) == FEED_PAGE_OK);
        }
    }
    host.initial_count = cli->feeds.directory.size;
    return cli;
}

static void drive_upload(struct Client* cli, FeedCreation* creation) {
    for (size_t turns = 0; cli->net.states[creation->request].state == CON_SENDING; turns++) {
        assert(turns < 6);
        return_buffer(cli);
        client_poll(cli);
    }
    assert(host.uploads[host.active].ended);
}

static void destroy(struct Client* cli, FeedCreation* creation) {
    feed_create_destroy(cli, creation);
    return_buffer(cli);
    for (size_t i = 0; i < 2; i++) {
        free(host.uploads[i].bytes);
    }
    for (size_t i = 0; i < BUFFER_BUCKETS; i++) {
        assert(cli->pool.buckets[i].available == cli->pool.buckets[i].capacity);
    }
    destroy_client(cli);
}

static void successful(bool existing, bool immediate) {
    FeedCreation creation = {0};
    struct Client* cli = setup(&creation, existing);
    FeedPage* previous_pages = existing ? cli->feeds.items[0].pages : NULL;
    assert(feed_create(cli, &creation, created, &host) == CLIENT_OK);
    HashT id = creation.entry.id;
    host.immediate = immediate;
    host.destroy_on_ready = immediate;
    assert(!feed_collection_find(&cli->feeds, &id));
    assert(!host.requests[0] && !host.requests[1]);
    if (immediate) {
        for (size_t turns = 0; creation.request; turns++) {
            assert(turns < 8);
            client_poll(cli);
        }
    } else {
        for (int phase = FEED_CREATE_DIRECTORY; phase <= FEED_CREATE_PAGE; phase++) {
            assert(creation.phase == phase);
            drive_upload(cli, &creation);
            assert(respond(cli, creation.request, true) == CLIENT_PARSE_DONE);
            if (phase == FEED_CREATE_DIRECTORY) {
                assert(!feed_collection_find(&cli->feeds, &id));
                client_poll(cli);
                assert(!host.requests[0]); // The old host copy must return before the next PUT.
            }
        }
    }

    assert(host.callbacks == 1 && host.result == CLIENT_PARSE_DONE);
    assert(cli->feeds.directory.size == host.initial_count + 1);
    Feed* feed = feed_collection_find(&cli->feeds, &id);
    assert(feed && feed->size == 1 && !feed->pages[0].size && !feed->current_page_number);
    if (existing) {
        assert(cli->feeds.items[0].pages == previous_pages);
        assert(hash_is_equal(&cli->feeds.items[1].id, &id));
    }
    destroy(cli, &creation);
}

static void retry_failure(int failed_phase, bool cancel) {
    FeedCreation creation = {0};
    struct Client* cli = setup(&creation, true);
    assert(feed_create(cli, &creation, created, &host) == CLIENT_OK);
    HashT id = creation.entry.id;
    if (failed_phase == FEED_CREATE_PAGE) {
        drive_upload(cli, &creation);
        assert(respond(cli, creation.request, true) == CLIENT_PARSE_DONE);
    }
    drive_upload(cli, &creation);
    Upload* upload = &host.uploads[host.active];
    size_t size = upload->received;
    uint8_t* ciphertext = malloc(size);
    assert(ciphertext);
    memcpy(ciphertext, upload->bytes, size);
    Request request = upload->request;
    if (cancel) {
        assert(feed_create_cancel(cli, &creation) == CLIENT_OK);
    } else {
        assert(respond(cli, creation.request, false) == CLIENT_ERR);
    }
    assert(host.callbacks == 1 && host.result == CLIENT_ERR);
    assert(cli->feeds.directory.size == 2);
    assert(!feed_collection_find(&cli->feeds, &id));
    return_buffer(cli);
    assert(feed_create_retry(cli, &creation) == CLIENT_OK);
    drive_upload(cli, &creation);
    upload = &host.uploads[host.active];
    assert(upload->received == size && memcmp(upload->bytes, ciphertext, size) == 0);
    assert(memcmp(&upload->request.data.blob, &request.data.blob, sizeof(BlobRequest)) == 0);
    free(ciphertext);
    assert(respond(cli, creation.request, true) == CLIENT_PARSE_DONE);
    if (failed_phase == FEED_CREATE_DIRECTORY) {
        drive_upload(cli, &creation);
        assert(respond(cli, creation.request, true) == CLIENT_PARSE_DONE);
    }
    assert(host.callbacks == 2 && host.result == CLIENT_PARSE_DONE);
    assert(host.requests[0] == (failed_phase == FEED_CREATE_PAGE ? 2 : 1));
    assert(feed_collection_find(&cli->feeds, &id));
    destroy(cli, &creation);
}

static void abandoned_page(void) {
    FeedCreation creation = {0};
    struct Client* cli = setup(&creation, false);
    assert(feed_create(cli, &creation, created, &host) == CLIENT_OK);
    HashT id = creation.entry.id;
    drive_upload(cli, &creation);
    assert(respond(cli, creation.request, true) == CLIENT_PARSE_DONE);
    assert(!feed_collection_find(&cli->feeds, &id));
    assert(!host.requests[0]); // The reference is saved before any page upload begins.

    Upload* directory_upload = &host.uploads[1];
    size_t size = directory_upload->received;
    uint8_t* saved = malloc(size);
    assert(saved);
    memcpy(saved, directory_upload->bytes, size);
    assert(feed_create_cancel(cli, &creation) == CLIENT_OK);
    destroy(cli, &creation);

    // A fresh client can discover the feed from the node's saved directory alone.
    cli = setup(&creation, false);
    BlobCrypt crypt = {0};
    assert(decrypt_blob_header(
        &crypt, saved, ENCRYPTED_BLOB_HEADER_SIZE, &cli->account.data_key
    ) == 0);
    Buffer plaintext = {
        saved + ENCRYPTED_BLOB_HEADER_SIZE,
        (uint32_t)(size - ENCRYPTED_BLOB_HEADER_SIZE),
        (uint32_t)(size - ENCRYPTED_BLOB_HEADER_SIZE),
    };
    assert(decrypt_blob_chunk(&crypt, &plaintext, true) == 0);
    FeedDirectory directory = {0};
    assert(parse_feed_directory(&directory, plaintext.b, plaintext.size) == FEED_DIRECTORY_OK);
    assert(feed_collection_load(&cli->feeds, &directory) == FEED_DIRECTORY_OK);
    Feed* feed = feed_collection_find(&cli->feeds, &id);
    assert(feed && !feed->pages && !feed->current_page_number);
    free(saved);
    destroy(cli, &creation);
}

static void rejected_creation(void) {
    FeedCreation creation = {0};
    struct Client* cli = setup(&creation, false);
    cli->logged_in = false;
    assert(feed_create(cli, &creation, created, &host) == CLIENT_ERR);
    cli->logged_in = true;

    ContextID reserved[MAX_CONNS];
    size_t count = 0;
    for (;;) {
        ContextID id = networker_new_context(&cli->net);
        if (!valid_id(id)) {
            break;
        }
        reserved[count++] = id;
    }
    assert(feed_create(cli, &creation, created, &host) == CLIENT_CONN_BUSY);
    assert(creation.phase == FEED_CREATE_EMPTY && !creation.feed.pages);
    assert(!creation.page_ciphertext.b && !creation.directory_ciphertext.b);
    assert(!cli->feeds.directory.size && !host.callbacks);
    for (size_t i = 0; i < count; i++) {
        networker_close_context(&cli->net, reserved[i]);
    }

    host.reject_begin = true;
    assert(feed_create(cli, &creation, created, &host) == CLIENT_OK);
    client_poll(cli);
    assert(!creation.request && host.callbacks == 1 && host.result == CLIENT_ERR);
    assert(!cli->feeds.directory.size);
    host.reject_begin = false;
    assert(feed_create_retry(cli, &creation) == CLIENT_OK);
    assert(feed_create_cancel(cli, &creation) == CLIENT_OK);
    assert(host.callbacks == 2 && !creation.request);
    destroy(cli, &creation);
}

int main(void) {
    assert(sodium_init() >= 0);
    successful(false, false);
    successful(true, false);
    successful(false, true);
    for (int phase = FEED_CREATE_DIRECTORY; phase <= FEED_CREATE_PAGE; phase++) {
        retry_failure(phase, false);
        retry_failure(phase, true);
    }
    rejected_creation();
    abandoned_page();
    return 0;
}
