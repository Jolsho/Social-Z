/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "client.h"
#include "feed/feed_directory_requests.h"
#include "feed/post_publish.h"
#include "feed/feed_page_requests.h"
#include "networking/context.h"
#include "networking/dispatch.h"
#include "crypto/encrypted_blob.h"
#include "feed/feed_page_codec.h"
#include "sz_common/hash.h"
#include <assert.h>
#include <stdlib.h>
#include <sodium.h>

typedef struct Upload {
    Request request;
    Buffer* held;
    uint8_t* bytes;
    size_t received;
    bool header, ended;
} Upload;

static const HashT feed_id = {{0x42}};

static struct {
    Upload uploads[MAX_CONNS];
    uint8_t* file_bytes;
    size_t file_size;
    StorageID file, pending_file;
    FileCall pending;
    Buffer* buffer;
    uint64_t offset;
    size_t package_requests, feed_requests, directory_requests, callbacks, file_callbacks, aborts;
    size_t initial_posts;
    int result;
    bool immediate, fail_read, reject_begin, destroy_on_ready;
} host;
static HashT feed_label;
static HashT directory_label;

static int respond(struct Client* cli, ContextID id, bool accepted) {
    uint8_t bytes[BLOB_PUT_RESPONSE_SIZE];
    marshal_blob_put_response(bytes, accepted ? BLOB_PUT_STORED : BLOB_PUT_REJECTED);
    uint64_t consumed;
    return client_parse_response(cli, id, bytes, sizeof(bytes), &consumed);
}

int request_begin(struct Client* cli, ContextID id) {
    (void)cli;
    Upload* upload = &host.uploads[id];
    assert(!upload->held);
    free(upload->bytes);
    *upload = (Upload){0};
    return host.reject_begin ? CLIENT_ERR : CLIENT_OK;
}

int request_write(struct Client* cli, ContextID id, Buffer* buffer) {
    Upload* upload = &host.uploads[id];
    assert(!upload->held);
    if (!upload->header) {
        assert(parse_request(&upload->request, buffer->b, buffer->size) == 0);
        assert(upload->request.kind == REQUEST_BLOB_PUT &&
               verify_blob_request_signature(&upload->request));
        bool feed = hash_is_equal(&upload->request.data.blob.label, &feed_label);
        if (feed) {
            host.feed_requests++;
        } else if (hash_is_equal(&upload->request.data.blob.label, &directory_label)) {
            host.directory_requests++;
        } else {
            host.package_requests++;
            assert(hash_is_equal(
                &upload->request.data.blob.label, &cli->fs.sessions[host.file].name
            ));
        }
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
    return CLIENT_OK;
}

int request_end(struct Client* cli, ContextID id) {
    Upload* upload = &host.uploads[id];
    assert(upload->received == upload->request.data.blob.ciphertext_size);
    Hasher hasher = new_hasher();
    hash_update(&hasher, upload->bytes, upload->received);
    HashT hash = hash_finalize(&hasher);
    assert(hash_is_equal(&hash, &upload->request.data.blob.ciphertext_hash));
    if (hash_is_equal(&upload->request.data.blob.label, &directory_label)) {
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
        FeedDirectory directory = {0};
        assert(parse_feed_directory(&directory, plaintext.b, plaintext.size) == FEED_DIRECTORY_OK);
        assert(directory.size == cli->feeds.directory.size);
        assert(directory.entries[0].current_page_number == 9);
        assert(directory.entries[1].current_page_number == 8);
        feed_directory_destroy(&directory);
        free(copy);
    } else if (!hash_is_equal(&upload->request.data.blob.label, &feed_label)) {
        assert(upload->received == host.file_size);
        assert(memcmp(upload->bytes, host.file_bytes, host.file_size) == 0);
    }
    upload->ended = true;
    if (host.immediate) {
        assert(respond(cli, id, true) == CLIENT_PARSE_DONE);
    }
    return CLIENT_OK;
}

void request_abort(struct Client* cli, ContextID id) {
    (void)cli;
    (void)id;
    host.aborts++;
}

static int queue(StorageID id, FileCall call, Buffer* buffer) {
    assert(!host.pending);
    host.pending_file = id;
    host.pending = call;
    host.buffer = buffer;
    return CLIENT_OK;
}

int storage_open(struct Client* cli, StorageID id, StorageMode mode, const HashT* name) {
    (void)cli;
    assert(mode == STORAGE_CREATE && !name);
    return queue(id, FILE_OPEN, NULL);
}

int storage_read(struct Client* cli, StorageID id, uint64_t offset, Buffer* buffer) {
    (void)cli;
    assert(id == host.file);
    host.offset = offset;
    return queue(id, FILE_READ, buffer);
}

int storage_seal(struct Client* cli, StorageID id) {
    (void)cli;
    return queue(id, FILE_SEAL, NULL);
}

int storage_close(struct Client* cli, StorageID id) {
    (void)cli;
    return queue(id, FILE_CLOSE, NULL);
}

int storage_write(struct Client* cli, StorageID id, Buffer* buffer) {
    (void)cli;
    (void)id;
    (void)buffer;
    assert(!"Fixture begins with an already prepared package");
    return CLIENT_ERR;
}

int storage_commit(struct Client* cli, StorageID id, const HashT* name) {
    (void)cli;
    (void)id;
    (void)name;
    assert(!"Publication leaves prepared files owned by its caller");
    return CLIENT_ERR;
}

int storage_remove(struct Client* cli, StorageID id, const HashT* name) {
    (void)cli;
    (void)id;
    (void)name;
    assert(!"A failed publication must not delete data");
    return CLIENT_ERR;
}

static void file_ready(struct Client* cli, StorageID id, void* context) {
    (void)context;
    assert(cli->fs.sessions[id].result == STORAGE_OK);
    host.file_callbacks++;
}

static void complete_file(struct Client* cli) {
    FileCall call = host.pending;
    StorageID id = host.pending_file;
    Buffer* buffer = host.buffer;
    host.pending = FILE_NONE;
    host.buffer = NULL;
    if (call == FILE_READ) {
        assert(buffer->size <= host.file_size - host.offset);
        if (!host.fail_read) {
            memcpy(buffer->b, host.file_bytes + host.offset, buffer->size);
        }
        client_storage_buffer_ready(cli, id, buffer, host.fail_read ? STORAGE_ERROR : STORAGE_OK);
    } else if (call == FILE_CLOSE) {
        client_storage_finished(cli, id, STORAGE_OK);
    } else {
        assert(call == FILE_OPEN || call == FILE_SEAL);
        client_storage_ready(cli, id, STORAGE_OK, call == FILE_SEAL ? host.file_size : 0);
    }
}

static void return_buffer(struct Client* cli, ContextID id) {
    Buffer* buffer = host.uploads[id].held;
    host.uploads[id].held = NULL;
    client_return_buffer(cli, buffer);
}

static void published(struct Client* cli, PostPublication* publication, int result, void* context) {
    assert(context == &host.callbacks && !publication->request);
    assert(cli->fs.sessions[host.file].on_ready == file_ready);
    assert(cli->fs.sessions[host.file].state == FS_IDLE);
    host.callbacks++;
    host.result = result;
    if (host.destroy_on_ready) {
        post_publish_destroy(cli, publication);
    }
}

static struct Client* setup(uint8_t post[POST_SIZE]) {
    memset(&host, 0, sizeof(host));
    feed_page_label(&feed_label, &feed_id, 8);
    host.initial_posts = 1;
    struct Client* cli = init_client(0);
    assert(cli);
    FeedDirectory directory = {.entries = calloc(2, sizeof(FeedDirectoryEntry)), .size = 2};
    assert(directory.entries);
    directory.entries[0] = (FeedDirectoryEntry){.id = feed_id, .current_page_number = 8};
    directory.entries[1] = (FeedDirectoryEntry){.id = {{0x43}}, .current_page_number = 8};
    assert(feed_collection_load(&cli->feeds, &directory) == FEED_DIRECTORY_OK);
    uint8_t seed[32] = {9};
    assert(crypto_sign_seed_keypair(cli->keys.pub.b, cli->keys.priv.b, seed) == 0);
    cli->logged_in = true;
    cli->account.current_feed_page = 8;
    cli->account.data_key = (Key){{11}};
    memcpy(cli->account.signing_seed.b, seed, sizeof(seed));
    cli->feeds.items[0].current_page_number = 8;

    // Fake host provides a prepared encrypted package larger than one upload write.
    size_t plaintext_size = CRYPT_RECORD_MAX + 14;
    uint8_t* plaintext = calloc(plaintext_size, 1);
    assert(plaintext);
    plaintext[1] = 1;
    plaintext[5] = 1;
    uint64_t payload = plaintext_size - 14;
    for (size_t i = 14; i > 6; payload >>= 8) {
        plaintext[--i] = (uint8_t)payload;
    }
    host.file_size = encrypted_blob_size(plaintext_size);
    host.file_bytes = malloc(host.file_size);
    assert(host.file_bytes);
    Key package_key = {{7}};
    BlobCrypt crypt = {0};
    assert(encrypt_blob_header(&crypt, host.file_bytes, &package_key) == 0);
    size_t output = ENCRYPTED_BLOB_HEADER_SIZE;
    for (size_t offset = 0; offset < plaintext_size;) {
        size_t take = plaintext_size - offset;
        if (take > CRYPT_RECORD_MAX) {
            take = CRYPT_RECORD_MAX;
        }
        Buffer chunk = {
            host.file_bytes + output, (uint32_t)(host.file_size - output), (uint32_t)take,
        };
        memcpy(chunk.b, plaintext + offset, take);
        offset += take;
        assert(encrypt_blob_chunk(&crypt, &chunk, offset == plaintext_size) == 0);
        output += chunk.size;
    }
    free(plaintext);
    host.file = filesystem_open(&cli->fs, STORAGE_CREATE, NULL, file_ready, NULL);
    complete_file(cli);
    client_poll(cli);
    filesystem_seal(&cli->fs, host.file);
    complete_file(cli);
    client_poll(cli);
    Hasher hasher = new_hasher();
    hash_update(&hasher, host.file_bytes, host.file_size);
    cli->fs.sessions[host.file].name = hash_finalize(&hasher);

    memset(post, 0, POST_SIZE);
    memcpy(post + POST_ORIGIN_OFFSET, cli->keys.pub.b, KEY_SIZE);
    memcpy(post + POST_PACKAGE_HASH_OFFSET, cli->fs.sessions[host.file].name.b, HASH_SIZE);
    memcpy(post + POST_PACKAGE_KEY_OFFSET, package_key.b, KEY_SIZE);
    uint32_t count = 1;
    memcpy(post + POST_BLOB_COUNT_OFFSET, &count, sizeof(count));
    FeedPage page = {0};
    assert(feed_page_init(&page, 8) == FEED_PAGE_OK);
    assert(feed_page_append_posts(&page, post, POST_SIZE) == FEED_PAGE_OK);
    assert(feed_store_page(&cli->feeds.items[0], &page) == FEED_PAGE_OK);
    return cli;
}

static void drive_upload(struct Client* cli, PostPublication* publication) {
    ContextID id = publication->request;
    assert(cli->net.states[id].context == publication);
    assert(cli->net.states[id].handler_id == HANDLER_ID_POST_PUBLISH);
    for (size_t turns = 0; cli->net.states[id].state == CON_SENDING; turns++) {
        assert(turns < 40);
        if (host.uploads[id].held) {
            return_buffer(cli, id);
        }
        if (host.pending) {
            complete_file(cli);
        }
        client_poll(cli);
    }
    assert(host.uploads[id].ended);
    assert(feed_find_page(&cli->feeds.items[0], 8)->size == host.initial_posts && !host.callbacks);
}

static void destroy(struct Client* cli, PostPublication* publication) {
    post_publish_destroy(cli, publication);
    for (ContextID id = 1; id < MAX_CONNS; id++) {
        if (host.uploads[id].held) {
            return_buffer(cli, id);
        }
        free(host.uploads[id].bytes);
    }
    filesystem_close(&cli->fs, host.file);
    complete_file(cli);
    client_poll(cli);
    for (size_t i = 0; i < BUFFER_BUCKETS; i++) {
        assert(cli->pool.buckets[i].available == cli->pool.buckets[i].capacity);
    }
    free(host.file_bytes);
    destroy_client(cli);
}

static void successful(bool immediate, bool destroy_on_ready) {
    uint8_t post[POST_SIZE];
    struct Client* cli = setup(post);
    PostPublication publication = {0};
    assert(post_publish(
        cli, &publication, host.file, &feed_id, post, published, &host.callbacks
    ) == CLIENT_OK);
    host.immediate = immediate;
    host.destroy_on_ready = destroy_on_ready;
    if (immediate) {
        for (size_t turns = 0; publication.request; turns++) {
            assert(turns < 40);
            if (host.pending) {
                complete_file(cli);
            }
            client_poll(cli);
        }
    } else {
        ContextID package = publication.request;
        drive_upload(cli, &publication);
        assert(respond(cli, package, true) == CLIENT_PARSE_DONE);
        assert(publication.phase == POST_PUBLISH_FEED && publication.request == package);
        assert(host.uploads[package].held);
        client_poll(cli);
        assert(!host.feed_requests); // The same context must wait for the previous send copy.
        drive_upload(cli, &publication);
        ContextID feed = publication.request;
        Upload* upload = &host.uploads[feed];
        uint8_t* copy = malloc(upload->received);
        assert(copy);
        memcpy(copy, upload->bytes, upload->received);
        BlobCrypt crypt = {0};
        assert(decrypt_blob_header(
            &crypt, copy, ENCRYPTED_BLOB_HEADER_SIZE, &cli->account.data_key
        ) == 0);
        Buffer chunk = {
            copy + ENCRYPTED_BLOB_HEADER_SIZE,
            (uint32_t)(upload->received - ENCRYPTED_BLOB_HEADER_SIZE),
            (uint32_t)(upload->received - ENCRYPTED_BLOB_HEADER_SIZE),
        };
        assert(decrypt_blob_chunk(&crypt, &chunk, true) == 0);
        FeedPage decoded = {0};
        assert(parse_feed_page(&decoded, chunk.b, chunk.size, &feed_id) == FEED_PAGE_OK);
        assert(decoded.size == 2 && memcmp(decoded.posts + POST_SIZE, post, POST_SIZE) == 0);
        feed_page_destroy(&decoded);
        free(copy);
        assert(respond(cli, feed, true) == CLIENT_PARSE_DONE);
        assert(host.uploads[feed].held->b); // Publication released its source, not this host copy.
    }
    assert(host.callbacks == 1 && host.result == CLIENT_PARSE_DONE);
    assert(publication.phase == (destroy_on_ready ? POST_PUBLISH_EMPTY : POST_PUBLISH_DONE));
    assert(!publication.ciphertext.b);
    assert(feed_find_page(&cli->feeds.items[0], 8)->size == 2);
    assert(host.package_requests == 1 && host.feed_requests == 1);
    destroy(cli, &publication);
}

static void selected_feed(void) {
    uint8_t post[POST_SIZE];
    struct Client* cli = setup(post);
    HashT selected = {{0x43}};
    FeedPage page = {0};
    assert(feed_page_init(&page, 8) == FEED_PAGE_OK);
    assert(feed_page_append_posts(&page, post, POST_SIZE) == FEED_PAGE_OK);
    assert(feed_store_page(&cli->feeds.items[1], &page) == FEED_PAGE_OK);
    feed_page_label(&feed_label, &selected, 8);

    PostPublication publication = {0};
    assert(post_publish(
        cli, &publication, host.file, &selected, post, published, &host.callbacks
    ) == CLIENT_OK);
    assert(publication.feed_index == 1);
    for (int phase = POST_PUBLISH_PACKAGE; phase <= POST_PUBLISH_FEED; phase++) {
        drive_upload(cli, &publication);
        ContextID id = publication.request;
        assert(respond(cli, id, true) == CLIENT_PARSE_DONE);
        return_buffer(cli, id);
    }
    assert(feed_find_page(&cli->feeds.items[0], 8)->size == 1);
    assert(feed_find_page(&cli->feeds.items[1], 8)->size == 2);
    assert(host.callbacks == 1 && host.result == CLIENT_PARSE_DONE);
    destroy(cli, &publication);
}

static void retry_failed(bool fail_page, bool lost_reply) {
    uint8_t post[POST_SIZE];
    struct Client* cli = setup(post);
    PostPublication publication = {0};
    assert(post_publish(
        cli, &publication, host.file, &feed_id, post, published, &host.callbacks
    ) == CLIENT_OK);
    drive_upload(cli, &publication);
    if (fail_page) {
        ContextID package = publication.request;
        assert(respond(cli, package, true) == CLIENT_PARSE_DONE);
        return_buffer(cli, package);
        drive_upload(cli, &publication);
    }
    ContextID failed = publication.request;
    Request previous = host.uploads[failed].request;
    size_t size = host.uploads[failed].received;
    uint8_t* bytes = malloc(size);
    assert(bytes);
    memcpy(bytes, host.uploads[failed].bytes, size);
    if (lost_reply) {
        assert(client_request_failed(cli, failed) == CLIENT_ERR);
    } else {
        assert(respond(cli, failed, false) == CLIENT_ERR);
    }
    assert(host.callbacks == 1 && host.result == CLIENT_ERR && !publication.request);
    assert(feed_find_page(&cli->feeds.items[0], 8)->size == 1);
    assert(publication.phase == (fail_page ? POST_PUBLISH_FEED : POST_PUBLISH_PACKAGE));
    return_buffer(cli, failed);
    host.callbacks = 0;
    assert(post_publish_retry(cli, &publication) == CLIENT_OK);
    drive_upload(cli, &publication);
    ContextID retry = publication.request;
    assert(host.uploads[retry].received == size);
    assert(memcmp(host.uploads[retry].bytes, bytes, size) == 0);
    uint8_t first[BLOB_PUT_REQUEST_SIZE], second[BLOB_PUT_REQUEST_SIZE];
    marshal_blob_request(first, &previous);
    marshal_blob_request(second, &host.uploads[retry].request);
    assert(memcmp(first, second, sizeof(first)) == 0); // Signature, label, hash and length also match.
    free(bytes);
    assert(respond(cli, retry, true) == CLIENT_PARSE_DONE);
    if (!fail_page) {
        return_buffer(cli, retry);
        drive_upload(cli, &publication);
        assert(respond(cli, publication.request, true) == CLIENT_PARSE_DONE);
    }
    assert(host.callbacks == 1 && host.result == CLIENT_PARSE_DONE);
    assert(host.package_requests == (fail_page ? 1 : 2));
    assert(host.feed_requests == (fail_page ? 2 : 1));
    assert(feed_find_page(&cli->feeds.items[0], 8)->size == 2);
    destroy(cli, &publication);
}

static void cancelled(bool page, bool destroy_on_ready) {
    uint8_t post[POST_SIZE];
    struct Client* cli = setup(post);
    PostPublication publication = {0};
    assert(post_publish(
        cli, &publication, host.file, &feed_id, post, published, &host.callbacks
    ) == CLIENT_OK);
    host.destroy_on_ready = destroy_on_ready;
    if (page) {
        drive_upload(cli, &publication);
        ContextID id = publication.request;
        assert(respond(cli, id, true) == CLIENT_PARSE_DONE);
        return_buffer(cli, id);
        client_poll(cli); // Page header is retained by the host.
    } else {
        client_poll(cli);
        return_buffer(cli, publication.request);
        client_poll(cli); // Package file read is pending.
        assert(host.pending == FILE_READ);
    }
    assert(post_publish_cancel(cli, &publication) == CLIENT_OK);
    if (!page) {
        assert(publication.request && !host.callbacks);
        complete_file(cli);
        client_poll(cli);
    }
    assert(host.callbacks == 1 && host.result == CLIENT_ERR && !publication.request);
    assert(feed_find_page(&cli->feeds.items[0], 8)->size == 1);
    assert((publication.ciphertext.b != NULL) == !destroy_on_ready);
    assert(host.feed_requests == (page ? 1 : 0));
    destroy(cli, &publication);
}

static void rejected_start(void) {
    uint8_t post[POST_SIZE];
    struct Client* cli = setup(post);
    PostPublication publication = {0};
    FeedPage* page = feed_find_page(&cli->feeds.items[0], 8);
    while (page->size < FEED_PAGE_MAX_POSTS) {
        assert(feed_page_append_posts(page, post, POST_SIZE) == FEED_PAGE_OK);
    }
    page->page_number = UINT64_MAX;
    cli->feeds.directory.entries[0].current_page_number = UINT64_MAX;
    assert(post_publish(
        cli, &publication, host.file, &feed_id, post, published, &host.callbacks
    ) == CLIENT_ERR);
    post[POST_PACKAGE_HASH_OFFSET] ^= 1;
    assert(post_publish(
        cli, &publication, host.file, &feed_id, post, published, &host.callbacks
    ) == CLIENT_ERR);
    assert(!host.callbacks && publication.phase == POST_PUBLISH_EMPTY && !publication.page.posts);
    destroy(cli, &publication);
}

static void local_failure(bool page, bool read) {
    uint8_t post[POST_SIZE];
    struct Client* cli = setup(post);
    PostPublication publication = {0};
    assert(post_publish(
        cli, &publication, host.file, &feed_id, post, published, &host.callbacks
    ) == CLIENT_OK);
    if (page) {
        drive_upload(cli, &publication);
        ContextID id = publication.request;
        assert(respond(cli, id, true) == CLIENT_PARSE_DONE);
        return_buffer(cli, id);
    }
    host.reject_begin = !read;
    host.fail_read = read;
    for (size_t turns = 0; publication.request; turns++) {
        assert(turns < 40);
        ContextID id = publication.request;
        if (host.uploads[id].held) {
            return_buffer(cli, id);
        }
        if (host.pending) {
            complete_file(cli);
        }
        client_poll(cli);
    }
    assert(host.callbacks == 1 && host.result == CLIENT_ERR);
    assert(feed_find_page(&cli->feeds.items[0], 8)->size == 1);
    assert(publication.phase == (page ? POST_PUBLISH_FEED : POST_PUBLISH_PACKAGE));
    destroy(cli, &publication);
}

static void full_networker(void) {
    uint8_t post[POST_SIZE];
    struct Client* cli = setup(post);
    PostPublication publication = {0};
    assert(post_publish(
        cli, &publication, host.file, &feed_id, post, published, &host.callbacks
    ) == CLIENT_OK);
    drive_upload(cli, &publication);
    ContextID package = publication.request;
    ContextID reserved[MAX_CONNS];
    size_t count = 0;
    for (;;) {
        ContextID next = networker_new_context(&cli->net);
        if (!valid_id(next)) {
            break;
        }
        assert(count < MAX_CONNS);
        reserved[count++] = next;
    }
    // Publication reuses its context even when every other slot is occupied.
    assert(respond(cli, package, true) == CLIENT_PARSE_DONE);
    assert(publication.phase == POST_PUBLISH_FEED && publication.request == package);
    assert(!host.callbacks && !host.feed_requests);
    assert(feed_find_page(&cli->feeds.items[0], 8)->size == 1);
    return_buffer(cli, package);
    drive_upload(cli, &publication);
    assert(respond(cli, publication.request, true) == CLIENT_PARSE_DONE);
    assert(host.package_requests == 1 && host.feed_requests == 1);
    assert(host.callbacks == 1 && host.result == CLIENT_PARSE_DONE);
    for (size_t i = 0; i < count; i++) {
        networker_close_context(&cli->net, reserved[i]);
    }
    destroy(cli, &publication);
}

static void cancelled_between_uploads(void) {
    uint8_t post[POST_SIZE];
    struct Client* cli = setup(post);
    PostPublication publication = {0};
    assert(post_publish(
        cli, &publication, host.file, &feed_id, post, published, &host.callbacks
    ) == CLIENT_OK);
    ContextID id = publication.request;
    drive_upload(cli, &publication);
    assert(respond(cli, id, true) == CLIENT_PARSE_DONE);
    assert(publication.phase == POST_PUBLISH_FEED && publication.request == id);

    Buffer* held = host.uploads[id].held;
    assert(held && cli->net.states[id].send_owner == BUFFER_TRANSPORT);
    client_poll(cli);
    assert(!host.feed_requests);
    host.destroy_on_ready = true;
    assert(post_publish_cancel(cli, &publication) == CLIENT_OK);
    assert(host.callbacks == 1 && host.result == CLIENT_ERR);
    assert(publication.phase == POST_PUBLISH_EMPTY);
    assert(cli->net.states[id].state == CON_CLOSING && !cli->net.states[id].context);
    // The prior request was acknowledged; cancellation must not abort it again.
    assert(!host.aborts);
    assert(memcmp(
        held->b, host.file_bytes + host.file_size - held->size, held->size
    ) == 0);
    return_buffer(cli, id);
    assert(cli->net.states[id].state == CON_DEAD && host.callbacks == 1);
    destroy(cli, &publication);
}

static void rollover(int failed_phase, int failure, bool immediate) {
    uint8_t post[POST_SIZE];
    struct Client* cli = setup(post);
    // Fill the page vector too: rollover must reserve capacity before remote writes.
    for (uint64_t number = 2; number < 5; number++) {
        FeedPage page = {0};
        assert(feed_page_init(&page, number) == FEED_PAGE_OK);
        assert(feed_store_page(&cli->feeds.items[0], &page) == FEED_PAGE_OK);
    }
    assert(cli->feeds.items[0].size == cli->feeds.items[0].cap);
    FeedPage* current = feed_find_page(&cli->feeds.items[0], 8);
    while (current->size < FEED_PAGE_MAX_POSTS) {
        assert(feed_page_append_posts(current, post, POST_SIZE) == FEED_PAGE_OK);
    }
    host.initial_posts = current->size;
    feed_page_label(&feed_label, &feed_id, 9);
    AccountHeader original = cli->account;
    PostPublication publication = {0};
    assert(post_publish(
        cli, &publication, host.file, &feed_id, post, published, &host.callbacks
    ) == CLIENT_OK);
    assert(publication.page.page_number == 9 && publication.page.size == 1);
    assert(cli->feeds.items[0].size < cli->feeds.items[0].cap);
    assert(memcmp(publication.page.posts, post, POST_SIZE) == 0);
    ContextID attempt = publication.request;

    host.immediate = immediate;
    if (immediate) {
        for (size_t turns = 0; publication.request; turns++) {
            assert(turns < 40);
            if (host.pending) {
                complete_file(cli);
            }
            client_poll(cli);
        }
    } else {
        for (int phase = POST_PUBLISH_PACKAGE; phase <= POST_PUBLISH_DIRECTORY; phase++) {
            assert(publication.phase == phase);
            assert(publication.request == attempt);
            drive_upload(cli, &publication);
            ContextID id = publication.request;
            assert(memcmp(&cli->account, &original, sizeof(original)) == 0);
            assert(cli->feeds.items[0].current_page_number == 8 && !feed_find_page(&cli->feeds.items[0], 9));

            if (phase == failed_phase) {
                Upload* upload = &host.uploads[id];
                size_t size = upload->received;
                uint8_t* bytes = malloc(size);
                assert(bytes);
                memcpy(bytes, upload->bytes, size);
                uint8_t request[BLOB_PUT_REQUEST_SIZE], retried[BLOB_PUT_REQUEST_SIZE];
                marshal_blob_request(request, &upload->request);
                if (failure == 1) {
                    assert(respond(cli, id, false) == CLIENT_ERR);
                } else if (failure == 2) {
                    assert(client_request_failed(cli, id) == CLIENT_ERR);
                } else {
                    assert(post_publish_cancel(cli, &publication) == CLIENT_OK);
                }
                assert(host.callbacks == 1 && host.result == CLIENT_ERR);
                assert(publication.phase == phase && !publication.request);
                assert(memcmp(&cli->account, &original, sizeof(original)) == 0);
                assert(!feed_find_page(&cli->feeds.items[0], 9));
                return_buffer(cli, id);
                host.callbacks = 0;

                assert(post_publish_retry(cli, &publication) == CLIENT_OK);
                attempt = publication.request;
                drive_upload(cli, &publication);
                id = publication.request;
                upload = &host.uploads[id];
                marshal_blob_request(retried, &upload->request);
                assert(upload->received == size && memcmp(upload->bytes, bytes, size) == 0);
                assert(memcmp(request, retried, sizeof(request)) == 0);
                free(bytes);
            }
            assert(respond(cli, id, true) == CLIENT_PARSE_DONE);
            // Keep the host copy outstanding while the next upload is queued.
            assert(host.uploads[id].held);
        }
    }

    assert(cli->feeds.directory.entries[0].current_page_number == 9);
    assert(memcmp(&cli->account, &original, sizeof(original)) == 0);
    assert(cli->feeds.items[0].current_page_number == 9);
    assert(feed_find_page(&cli->feeds.items[0], 8)->size == FEED_PAGE_MAX_POSTS);
    FeedPage* next = feed_find_page(&cli->feeds.items[0], 9);
    assert(next && next->size == 1 && memcmp(next->posts, post, POST_SIZE) == 0);
    assert(host.callbacks == 1 && host.result == CLIENT_PARSE_DONE);
    assert(publication.phase == POST_PUBLISH_DONE);
    assert(!publication.ciphertext.b && !publication.directory_ciphertext.b);
    assert(host.package_requests == 1 + (failed_phase == POST_PUBLISH_PACKAGE));
    assert(host.feed_requests == 1 + (failed_phase == POST_PUBLISH_FEED));
    assert(host.directory_requests == 1 + (failed_phase == POST_PUBLISH_DIRECTORY));
    sodium_memzero(&original, sizeof(original));
    destroy(cli, &publication);
}

int main(void) {
    feed_directory_label(&directory_label);
    feed_page_label(&feed_label, &feed_id, 8);
    selected_feed();
    successful(false, false);
    successful(true, false);
    successful(false, true);
    successful(true, true);
    retry_failed(false, false);
    retry_failed(true, false);
    retry_failed(false, true);
    retry_failed(true, true);
    cancelled(false, false);
    cancelled(true, false);
    cancelled(false, true);
    cancelled(true, true);
    rejected_start();
    local_failure(false, false);
    local_failure(true, false);
    local_failure(false, true);
    full_networker();
    cancelled_between_uploads();
    rollover(0, 0, false);
    rollover(0, 0, true);
    for (int phase = POST_PUBLISH_PACKAGE; phase <= POST_PUBLISH_DIRECTORY; phase++) {
        for (int failure = 1; failure <= 3; failure++) {
            rollover(phase, failure, false);
        }
    }
    return 0;
}
