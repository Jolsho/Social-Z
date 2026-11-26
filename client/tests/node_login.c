/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "node_login.h"
#include "account/account.h"
#include "blob/blob_delete.h"
#include "blob/blob_put.h"
#include "client.h"
#include "feed/feed_directory_requests.h"
#include "feed/feed_page_requests.h"
#include "feed/post_open.h"
#include "feed/post_publish.h"
#include "package/package_codec.h"
#include "package/package_load.h"
#include "package/package_prepare.h"
#include "sz_common/hash.h"
#include <assert.h>
#include <sodium.h>

static struct {
    ContextID id;
    uint8_t body[1024];
    size_t size;
    bool ended;
    bool expect_missing;
} host;

static uint8_t post_payload[] = "A package stored on the node.";
static const uint64_t post_page = 3;
static const HashT package_labels[] = {{{31}}, {{32}}};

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
        int terminal = host.expect_missing ? CLIENT_NOT_FOUND : CLIENT_PARSE_DONE;
        host.expect_missing = false;

        // Deliver only the HTTP body, in slices borrowed by the client parser.
        assert(size && size <= sizeof(reply));
        for (size_t offset = 0; offset < size;) {
            size_t take = size - offset < 17 ? size - offset : 17;
            uint64_t consumed;
            int result = client_parse_response(cli, id, reply + offset, take, &consumed);
            assert(consumed == take);
            offset += take;
            assert(result == (offset < size ? CLIENT_OK : terminal));
        }
    }
    assert(0 && "client did not finish the test requests");
    return 0;
}

static size_t marshal_test_package(uint8_t* bytes, size_t capacity) {
    PackageBlob blob = {.size = sizeof(post_payload) - 1, .bytes = post_payload};
    Package package = {.created_at = 42, .blobs = &blob, .blob_count = 1, .size = blob.size};
    PackageMarshaler marshal = {0};
    size_t size;
    assert(marshal_package(&marshal, &package, bytes, capacity, &size) == PACKAGE_DONE);
    return size;
}

static void store_posts(
    struct Client* cli, const HashT* feed_id, size_t count, uint16_t port, TestPostSocial post_social
) {
    const Key package_key = {{23}};
    uint8_t bytes[256];
    Buffer ciphertext = {bytes, sizeof(bytes), (uint32_t)marshal_test_package(bytes, sizeof(bytes))};
    HashT hash;
    ContextID id;
    assert(blob_encrypt_in_place(&ciphertext, &package_key, &hash) == CLIENT_OK);

    uint8_t post[POST_SIZE] = {0};
    memcpy(post + POST_ORIGIN_OFFSET, cli->keys.pub.b, KEY_SIZE);
    memcpy(post + POST_PACKAGE_HASH_OFFSET, hash.b, HASH_SIZE);
    memcpy(post + POST_PACKAGE_KEY_OFFSET, package_key.b, KEY_SIZE);
    FeedPage page = {0};
    assert(feed_page_init(&page, post_page) == FEED_PAGE_OK);
    for (size_t i = 0; i < count; i++) {
        const HashT* label = &package_labels[i];
        assert(blob_put(cli, label, ciphertext.b, ciphertext.size, &hash, &id) == CLIENT_OK);
        assert(drive(cli, port, post_social) == 1);
        memcpy(post + POST_PACKAGE_LABEL_OFFSET, label->b, HASH_SIZE);
        assert(feed_page_append_new_post(&page, post) == FEED_PAGE_OK);
    }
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

static void read_post(
    struct Client* cli, const HashT* feed_id, uint64_t number, size_t requests,
    uint16_t port, TestPostSocial post_social
) {
    PostOpen open = {0};
    PackageFile package = {0};
    bool completed = false;
    assert(post_open(
        cli, &open, feed_id, post_page, number, &package, post_opened, &completed
    ) == CLIENT_OK);
    assert(drive(cli, port, post_social) == requests && completed);
    assert(package.blob_count == 1 && package.created_at == 42);
    assert(package.blobs[0].size == sizeof(post_payload) - 1);

    uint8_t bytes[sizeof(post_payload) - 1];
    Buffer payload = {bytes, sizeof(bytes), sizeof(bytes)};
    completed = false;
    assert(package_file_read(
        cli, &package, 0, 0, &payload, package_file_ready, &completed
    ) == CLIENT_OK);
    assert(drive(cli, port, post_social) == 0 && completed);
    assert(payload.size == sizeof(bytes) && memcmp(payload.b, post_payload, sizeof(bytes)) == 0);

    completed = false;
    package_file_close(cli, &package, package_file_ready, &completed);
    assert(drive(cli, port, post_social) == 0 && completed);
}

static void package_deleted(struct Client* cli, ContextID id, int result, void* context) {
    (void)cli;
    (void)id;
    bool* completed = context;
    assert(result == CLIENT_PARSE_DONE && !*completed);
    *completed = true;
}

static void post_missing(struct Client* cli, StorageID file, StorageResult result, void* context) {
    (void)cli;
    bool* completed = context;
    assert(!file && result == STORAGE_NOT_FOUND && !*completed);
    *completed = true;
}

static void check_post_deletion(
    struct Client* cli, Feed* feed, uint16_t port, TestPostSocial post_social
) {
    const FeedPage* page = feed_find_page(feed, post_page);
    assert(page && page->size == 2);

    HashT deleted_label, first_hash, second_hash;
    post_get_package_label(page->posts, &deleted_label);
    post_get_package_hash(page->posts, &first_hash);
    post_get_package_hash(page->posts + POST_SIZE, &second_hash);
    assert(hash_is_equal(&first_hash, &second_hash));

    bool completed = false;
    ContextID id;
    assert(blob_delete(cli, &deleted_label, package_deleted, &completed, &id) == CLIENT_OK);
    assert(drive(cli, port, post_social) == 1 && completed);
    assert(page->size == 2);

    // No package has been opened yet, so this lookup must reach the node.
    PostOpen open = {0};
    PackageFile package = {0};
    completed = false;
    host.expect_missing = true;
    assert(post_open(
        cli, &open, &feed->id, post_page, 0, &package, post_missing, &completed
    ) == CLIENT_OK);
    assert(drive(cli, port, post_social) == 2 && completed); // Missing GET followed by page PUT.
    assert(!package.file && !package.blobs);
    page = feed_find_page(feed, post_page);
    assert(page && page->size == 1 && post_get_number(page->posts) == 1);

    // Read into a separate feed object so the assertions use what the node actually saved.
    Feed reloaded = {.id = feed->id};
    assert(feed_page_get(
        cli, &cli->keys.pub, &cli->account.data_key, post_page, &reloaded, &id
    ) == CLIENT_OK);
    assert(drive(cli, port, post_social) == 1);
    page = feed_find_page(&reloaded, post_page);
    assert(page && page->size == 1 && page->next_post_number == 2);
    assert(post_get_number(page->posts) == 1);
    HashT label;
    post_get_package_label(page->posts, &label);
    assert(hash_is_equal(&label, &package_labels[1]));
    feed_destroy(&reloaded);

    read_post(cli, &feed->id, 1, 1, port, post_social);
}

static void post_published(struct Client* cli, PostPublication* publication, int result, void* context) {
    (void)cli;
    bool* completed = context;
    assert(result == CLIENT_PARSE_DONE && publication->phase == POST_PUBLISH_DONE && !*completed);
    *completed = true;
}

static void check_post_publication(
    struct Client* cli, Feed* feed, uint16_t port, TestPostSocial post_social
) {
    const FeedPage* page = feed_find_page(feed, post_page);
    assert(page && page->size == 0);

    uint8_t bytes[256];
    Buffer plaintext = {bytes, sizeof(bytes), (uint32_t)marshal_test_package(bytes, sizeof(bytes))};
    bool completed = false;
    StorageID source = filesystem_open(&cli->fs, STORAGE_CREATE, NULL, package_file_ready, &completed);
    assert(source && drive(cli, port, post_social) == 0 && completed);

    completed = false;
    filesystem_write(&cli->fs, source, &plaintext);
    assert(drive(cli, port, post_social) == 0 && completed);
    completed = false;
    filesystem_seal(&cli->fs, source);
    assert(drive(cli, port, post_social) == 0 && completed);

    const Key key = {{23}};
    StorageID prepared;
    completed = false;
    assert(package_prepare(cli, source, &key, package_file_ready, &completed, &prepared) == CLIENT_OK);
    assert(drive(cli, port, post_social) == 0 && completed);
    assert(cli->fs.sessions[source].state == FS_FREE);

    uint8_t post[POST_SIZE] = {0};
    memcpy(post + POST_ORIGIN_OFFSET, cli->keys.pub.b, KEY_SIZE);
    memcpy(post + POST_PACKAGE_HASH_OFFSET, cli->fs.sessions[prepared].name.b, HASH_SIZE);
    memcpy(post + POST_PACKAGE_KEY_OFFSET, key.b, KEY_SIZE);
    PostPublication publication = {0};
    completed = false;
    assert(post_publish(
        cli, &publication, prepared, &feed->id, post, post_published, &completed
    ) == CLIENT_OK);
    assert(page->size == 0);
    assert(drive(cli, port, post_social) == 2 && completed);
    page = feed_find_page(feed, post_page);
    assert(page->size == 1 && page->next_post_number == 1);
    post_publish_destroy(cli, &publication);

    completed = false;
    filesystem_close(&cli->fs, prepared);
    assert(drive(cli, port, post_social) == 0 && completed);

    // Refetch the stored page and open the post using the label assigned during publication.
    ContextID id;
    assert(feed_page_get(
        cli, &cli->keys.pub, &cli->account.data_key, post_page, feed, &id
    ) == CLIENT_OK);
    assert(drive(cli, port, post_social) == 1);
    read_post(cli, &feed->id, 0, 1, port, post_social);
}

void check_client_node(
    uint16_t port, const KeyPair* owner, TestPostSocial post_social,
    NodeClientTest test, int cache_directory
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
    if (test == TEST_NODE_PUBLISH) {
        // Give the logged-in publisher an empty page to load before its first post.
        FeedPage page = {.page_number = post_page};
        assert(feed_page_put(fixture, &feed_id, &page, &id) == CLIENT_OK);
        assert(drive(fixture, port, post_social) == 1);
    } else if (test != TEST_NODE_LOGIN) {
        store_posts(fixture, &feed_id, test == TEST_NODE_DELETE ? 2 : 1, port, post_social);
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
    if (test != TEST_NODE_LOGIN) {
        test_storage_use_directory(cache_directory);
        Feed* feed = feed_collection_find(&cli->feeds, &feed_id);
        assert(feed && feed_page_get(
            cli, &cli->keys.pub, &cli->account.data_key, post_page, feed, &id
        ) == CLIENT_OK);
        assert(drive(cli, port, post_social) == 1);
        if (test == TEST_NODE_DELETE) {
            check_post_deletion(cli, feed, port, post_social);
        } else if (test == TEST_NODE_PUBLISH) {
            check_post_publication(cli, feed, port, post_social);
        } else {
            const FeedPage* page = feed_find_page(feed, post_page);
            assert(page && page->size == 1);
            // The first open downloads the package. The second uses the cached file.
            read_post(cli, &feed_id, 0, 1, port, post_social);
            read_post(cli, &feed_id, 0, 0, port, post_social);
        }
        test_storage_use_directory(-1);
    }
    destroy_client(cli);
}
