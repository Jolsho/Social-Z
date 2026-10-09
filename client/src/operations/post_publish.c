/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "client.h"
#include "operations/post_publish.h"
#include "operations/blob_put.h"
#include "operations/feed_page.h"
#include "codec/feed_page.h"
#include "codec/encrypted_blob.h"
#include <assert.h>
#include <sodium.h>

static void post_upload_complete_callback(
    struct Client* cli, ContextID id, int result, void* context
) {
    PostPublication* publication = context;
    assert(publication->request == id);
    publication->request = 0; // Borrowed file and upload state have been released.

    if (result == CLIENT_PARSE_DONE && publication->phase == POST_PUBLISH_PACKAGE) {
        publication->phase = POST_PUBLISH_FEED;
        if (post_publish_retry(cli, publication) == CLIENT_OK) {
            return; // Wait for the page's acknowledgement before notifying the caller.
        }
        result = CLIENT_ERR;
    } else if (result == CLIENT_PARSE_DONE) {
        // The caller keeps this page loaded and serializes its edits until completion.
        assert(feed_find_page(&cli->feed, publication->page.page_number));
        if (feed_store_page(&cli->feed, &publication->page) != FEED_PAGE_OK) {
            result = CLIENT_ERR;
        } else {
            publication->phase = POST_PUBLISH_DONE;
            sodium_memzero(publication->ciphertext.b, publication->ciphertext.cap);
            buffer_pool_push(&cli->pool, publication->ciphertext.b, publication->ciphertext.cap);
            publication->ciphertext = (Buffer){0};
        }
    }

    // A failed attempt retains staging for retry. The callback may destroy it instead.
    publication->ready(cli, publication, result, publication->context);
}

int post_publish_retry(struct Client* cli, PostPublication* publication) {
    if (publication->request ||
        (publication->phase != POST_PUBLISH_PACKAGE && publication->phase != POST_PUBLISH_FEED)) {
        return CLIENT_ERR;
    }

    int result;
    if (publication->phase == POST_PUBLISH_PACKAGE) {
        result = blob_put_file(
            cli, &publication->package_hash, publication->file,
            &publication->package_hash, &publication->request
        );
    } else {
        HashT label;
        feed_page_label(&label, publication->page.page_number);
        result = blob_put(
            cli, &label, publication->ciphertext.b,
            publication->ciphertext.size, &publication->feed_hash, &publication->request
        );
    }
    if (result == CLIENT_OK) {
        blob_put_on_complete(cli, publication->request, post_upload_complete_callback, publication);
    }
    return result;
}

int post_publish(
    struct Client* cli, PostPublication* publication, StorageID prepared,
    const uint8_t post[POST_SIZE],
    PostPublishCallback ready, void* context
) {
    assert(publication->phase == POST_PUBLISH_EMPTY && ready);
    if (!cli->logged_in || !prepared || prepared >= FS_SESSION_CAP || !post) {
        return CLIENT_ERR;
    }
    FileSession* file = &cli->fs.sessions[prepared];
    FeedPage* current = feed_find_page(&cli->feed, cli->account.current_feed_page);
    if (!current || file->state != FS_IDLE || !file->readable ||
        file->mode != STORAGE_CREATE || file->canceled ||
        memcmp(post + POST_ORIGIN_OFFSET, cli->keys.pub.b, KEY_SIZE) != 0 ||
        memcmp(post + POST_PACKAGE_HASH_OFFSET, file->name.b, HASH_SIZE) != 0) {
        return CLIENT_ERR;
    }
    if (current->size == FEED_PAGE_MAX_POSTS) {
        return POST_PUBLISH_FULL;
    }

    // Build private staging first; failures before queuing leave the live feed untouched.
    if (feed_page_init(&publication->page, current->page_number) != FEED_PAGE_OK ||
        feed_page_append_posts(
            &publication->page, current->posts, current->size * POST_SIZE
        ) != FEED_PAGE_OK ||
        feed_page_append_posts(&publication->page, post, POST_SIZE) != FEED_PAGE_OK) {
        post_publish_destroy(cli, publication);
        return CLIENT_ERR;
    }
    size_t capacity = encrypted_blob_size(
        FEED_PAGE_HEADER_SIZE + publication->page.size * POST_SIZE
    );
    Buffer* ciphertext = &publication->ciphertext;
    ciphertext->b = buffer_pool_pop(&cli->pool, &capacity);
    ciphertext->cap = (uint32_t)capacity;
    size_t written;
    if (!ciphertext->b || marshal_feed_page(
            ciphertext->b, ciphertext->cap, &written, &publication->page
        ) != FEED_PAGE_OK) {
        post_publish_destroy(cli, publication);
        return CLIENT_ERR;
    }
    ciphertext->size = (uint32_t)written;
    if (blob_encrypt_in_place(
            ciphertext, &cli->account.data_key, &publication->feed_hash
        ) != CLIENT_OK) {
        post_publish_destroy(cli, publication);
        return CLIENT_ERR;
    }

    publication->phase = POST_PUBLISH_PACKAGE;
    publication->file = prepared;
    publication->package_hash = file->name;
    publication->ready = ready;
    publication->context = context;
    int result = post_publish_retry(cli, publication);
    if (result != CLIENT_OK) {
        post_publish_destroy(cli, publication);
    }
    return result;
}

int post_publish_cancel(struct Client* cli, PostPublication* publication) {
    return publication->request
        ? client_cancel_request(cli, publication->request) : CLIENT_ERR;
}

void post_publish_destroy(struct Client* cli, PostPublication* publication) {
    assert(!publication->request);
    feed_page_destroy(&publication->page);
    if (publication->ciphertext.b) {
        sodium_memzero(publication->ciphertext.b, publication->ciphertext.cap);
        buffer_pool_push(&cli->pool, publication->ciphertext.b, publication->ciphertext.cap);
    }
    sodium_memzero(publication, sizeof(*publication));
}
