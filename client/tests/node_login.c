/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "node_login.h"
#include "account/account.h"
#include "blob/blob_put.h"
#include "client.h"
#include "feed/feed_directory_requests.h"
#include "feed/feed_page_requests.h"
#include "feed/post_open.h"
#include "package/package_codec.h"
#include "package/package_load.h"
#include "sz_common/hash.h"
#include <assert.h>
#include <sodium.h>

static struct {
    ContextID id;
    uint8_t body[1024];
    size_t size;
    bool ended;
} host;

static uint8_t post_payload[] = "A package stored on the node.";
static const uint64_t post_page = 3;

int request_begin(struct Client* cli, ContextID id) {
    (void)cli;
    assert(!host.id);
    host.id = id;
    host.size = 0;
    host.ended = false;
    return CLIENT_OK;
}

int request_write(struct Client* cli, ContextID id, Buffer* buffer) {
    assert(host.id == id && !host.ended);
    if (buffer->size > sizeof(host.body) - host.size) {
        return CLIENT_ERR;
    }
    // The test host takes its own copy, so the core can reuse its buffer immediately.
    memcpy(host.body + host.size, buffer->b, buffer->size);
    host.size += buffer->size;
    client_return_buffer(cli, buffer);
    return CLIENT_OK;
}

int request_end(struct Client* cli, ContextID id) {
    (void)cli;
    assert(host.id == id && host.size && !host.ended);
    host.ended = true;
    return CLIENT_OK;
}

void request_abort(struct Client* cli, ContextID id) {
    (void)cli;
    if (host.id == id) {
        host.id = 0;
    }
}

static size_t drive(struct Client* cli, uint16_t port, TestPostSocial post_social) {
    size_t requests = 0;
    for (size_t turns = 0; turns < 32; turns++) {
        test_storage_poll(cli);
        bool more = client_poll(cli);
        if (!host.id) {
            if (!more) {
                return requests;
            }
            continue;
        }
        if (!host.ended) {
            continue;
        }

        uint8_t reply[1024];
        size_t size = post_social(port, host.body, host.size, reply, sizeof(reply));
        ContextID id = host.id;
        host.id = 0;
        requests++;

        // Deliver only the HTTP body, in slices borrowed by the client parser.
        assert(size && size <= sizeof(reply));
        for (size_t offset = 0; offset < size;) {
            size_t take = size - offset < 17 ? size - offset : 17;
            uint64_t consumed;
            int result = client_parse_response(cli, id, reply + offset, take, &consumed);
            assert(consumed == take);
            offset += take;
            assert(result == (offset < size ? CLIENT_OK : CLIENT_PARSE_DONE));
        }
    }
    assert(0 && "client did not finish the test requests");
    return 0;
}

static void store_post(
    struct Client* cli, const HashT* feed_id, uint16_t port, TestPostSocial post_social
) {
    const Key package_key = {{23}};
    const HashT label = {{31}};
    PackageBlob blob = {.size = sizeof(post_payload) - 1, .bytes = post_payload};
    Package package = {.created_at = 42, .blobs = &blob, .blob_count = 1, .size = blob.size};
    PackageMarshaler marshal = {0};
    uint8_t bytes[256];
    size_t size;
    assert(marshal_package(&marshal, &package, bytes, sizeof(bytes), &size) == PACKAGE_DONE);

    Buffer ciphertext = {bytes, sizeof(bytes), (uint32_t)size};
    HashT hash;
    ContextID id;
    assert(blob_encrypt_in_place(&ciphertext, &package_key, &hash) == CLIENT_OK);
    assert(blob_put(cli, &label, ciphertext.b, ciphertext.size, &hash, &id) == CLIENT_OK);
    assert(drive(cli, port, post_social) == 1);

    uint8_t post[POST_SIZE] = {0};
    memcpy(post + POST_ORIGIN_OFFSET, cli->keys.pub.b, KEY_SIZE);
    memcpy(post + POST_PACKAGE_HASH_OFFSET, hash.b, HASH_SIZE);
    memcpy(post + POST_PACKAGE_KEY_OFFSET, package_key.b, KEY_SIZE);
    memcpy(post + POST_PACKAGE_LABEL_OFFSET, label.b, HASH_SIZE);
    FeedPage page = {0};
    assert(feed_page_init(&page, post_page) == FEED_PAGE_OK);
    assert(feed_page_append_new_post(&page, post) == FEED_PAGE_OK);
    assert(feed_page_put(cli, feed_id, &page, &id) == CLIENT_OK);
    assert(drive(cli, port, post_social) == 1);
    feed_page_destroy(&page);
}

static void post_opened(struct Client* cli, StorageID file, StorageResult result, void* context) {
    (void)cli;
    bool* completed = context;
    assert(file && result == STORAGE_OK && !*completed);
    *completed = true;
}

static void package_file_ready(struct Client* cli, StorageID file, void* context) {
    post_opened(cli, file, cli->fs.sessions[file].result, context);
}

static void check_post(
    struct Client* cli, const HashT* feed_id, uint16_t port, TestPostSocial post_social
) {
    Feed* feed = feed_collection_find(&cli->feeds, feed_id);
    ContextID id;
    assert(feed && feed_page_get(
        cli, &cli->keys.pub, &cli->account.data_key, post_page, feed, &id
    ) == CLIENT_OK);
    assert(drive(cli, port, post_social) == 1);
    const FeedPage* page = feed_find_page(feed, post_page);
    assert(page && page->size == 1);

    // The first open downloads and commits plaintext. The second uses the same cached file.
    for (int attempt = 0; attempt < 2; attempt++) {
        PostOpen open = {0};
        PackageFile package = {0};
        bool completed = false;
        assert(post_open(cli, &open, feed_id, post_page, 0, &package, post_opened, &completed) == CLIENT_OK);
        assert(drive(cli, port, post_social) == (attempt == 0 ? 1u : 0u) && completed);
        assert(package.blob_count == 1 && package.created_at == 42);
        assert(package.blobs[0].size == sizeof(post_payload) - 1);

        uint8_t bytes[sizeof(post_payload) - 1];
        Buffer payload = {bytes, sizeof(bytes), sizeof(bytes)};
        completed = false;
        assert(package_file_read(cli, &package, 0, 0, &payload, package_file_ready, &completed) == CLIENT_OK);
        assert(drive(cli, port, post_social) == 0 && completed);
        assert(payload.size == sizeof(bytes) && memcmp(payload.b, post_payload, sizeof(bytes)) == 0);

        completed = false;
        package_file_close(cli, &package, package_file_ready, &completed);
        assert(drive(cli, port, post_social) == 0 && completed);
    }
}

void check_client_node(
    uint16_t port, const KeyPair* owner, TestPostSocial post_social, int cache_directory
) {
    static const uint8_t password[] = "client node login test";
    const HashT feed_id = {{7}};
    AccountHeader account = {.data_key = {{9}}, .inbox_head_locator = {{11}}};
    assert(crypto_sign_ed25519_sk_to_seed(account.signing_seed.b, owner->priv.b) == 0);

    uint8_t encrypted[ENCRYPTED_ACCOUNT_HEADER_SIZE];
    assert(encrypt_account_header(encrypted, "alice", password, sizeof(password) - 1, &account) == 0);
    Hasher hash = new_hasher();
    hash_update(&hash, encrypted, sizeof(encrypted));
    HashT ciphertext_hash = hash_finalize(&hash), label;
    account_header_label(&label);

    // Provision through signed PUTs. The fresh client below receives only username and password.
    struct Client* fixture = init_client(0);
    assert(fixture);
    fixture->keys = *owner;
    fixture->account = account;
    fixture->logged_in = true;
    ContextID id;
    assert(blob_put(fixture, &label, encrypted, sizeof(encrypted), &ciphertext_hash, &id) == CLIENT_OK);
    assert(drive(fixture, port, post_social) == 1);

    FeedDirectoryEntry entry = {.id = feed_id, .first_page_number = 2, .current_page_number = post_page};
    FeedDirectory directory = {.entries = &entry, .size = 1};
    assert(feed_directory_put(fixture, &directory, &id) == CLIENT_OK);
    assert(drive(fixture, port, post_social) == 1);
    if (cache_directory >= 0) {
        store_post(fixture, &feed_id, port, post_social);
    }
    destroy_client(fixture);

    struct Client* cli = init_client(cache_directory >= 0 ? 1024 : 0);
    assert(cli);
    assert(client_login(cli, "alice", password, sizeof(password) - 1, &id) == CLIENT_OK);
    assert(!client_is_logged_in(cli));
    // Account, feed directory, and two absent optional contact records.
    assert(drive(cli, port, post_social) == 4);
    assert(client_is_logged_in(cli));

    Key public_key;
    assert(client_get_public_key(cli, public_key.b) == CLIENT_OK);
    assert(memcmp(public_key.b, owner->pub.b, KEY_SIZE) == 0);
    assert(memcmp(cli->account.data_key.b, account.data_key.b, KEY_SIZE) == 0);
    assert(hash_is_equal(&cli->account.inbox_head_locator, &account.inbox_head_locator));
    assert(cli->contacts.size == 0 && cli->feeds.directory.size == 1);
    const FeedDirectoryEntry* loaded = &cli->feeds.directory.entries[0];
    assert(hash_is_equal(&loaded->id, &feed_id));
    assert(loaded->first_page_number == 2 && loaded->current_page_number == post_page);
    if (cache_directory >= 0) {
        test_storage_use_directory(cache_directory);
        check_post(cli, &feed_id, port, post_social);
        test_storage_use_directory(-1);
    }
    destroy_client(cli);
}
