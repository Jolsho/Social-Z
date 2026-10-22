/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "client.h"
#include "operations/post_publish.h"
#include "operations/blob_put.h"
#include "operations/feed_page.h"
#include "codec/account.h"
#include "codec/feed_page.h"
#include "codec/encrypted_blob.h"
#include "sz_common/hash.h"
#include <assert.h>
#include <sodium.h>

static void post_upload_complete_callback(
    struct Client* cli, ContextID id, int result, void* context
) {
    PostPublication* publication = context;
    assert(publication->request == id);
    publication->request = 0; // Borrowed file and upload state have been released.

    if (result == CLIENT_PARSE_DONE &&
        (publication->phase == POST_PUBLISH_PACKAGE ||
         (publication->phase == POST_PUBLISH_FEED && publication->account_ciphertext.b))) {
        publication->phase = publication->phase == POST_PUBLISH_PACKAGE
            ? POST_PUBLISH_FEED : POST_PUBLISH_ACCOUNT;
        if (post_publish_retry(cli, publication) == CLIENT_OK) {
            return; // Each acknowledgement queues the next required write.
        }
        result = CLIENT_ERR;
    } else if (result == CLIENT_PARSE_DONE) {
        // Capacity was reserved before upload; the caller serializes feed/account changes.
        uint64_t page_number = publication->page.page_number;
        if (feed_store_page(&cli->feed, &publication->page) != FEED_PAGE_OK) {
            result = CLIENT_ERR;
        } else {
            if (publication->phase == POST_PUBLISH_ACCOUNT) {
                cli->account.current_feed_page = page_number;
                cli->feed.current_page_number = page_number;
            }
            publication->phase = POST_PUBLISH_DONE;
            Buffer* buffers[] = {&publication->ciphertext, &publication->account_ciphertext};
            for (size_t i = 0; i < 2; i++) {
                if (buffers[i]->b) {
                    sodium_memzero(buffers[i]->b, buffers[i]->cap);
                    buffer_pool_push(&cli->pool, buffers[i]->b, buffers[i]->cap);
                    *buffers[i] = (Buffer){0};
                }
            }
        }
    }

    // A failed attempt retains staging for retry. The callback may destroy it instead.
    publication->ready(cli, publication, result, publication->context);
}

int post_publish_retry(struct Client* cli, PostPublication* publication) {
    if (publication->request ||
        (publication->phase != POST_PUBLISH_PACKAGE &&
         publication->phase != POST_PUBLISH_FEED && publication->phase != POST_PUBLISH_ACCOUNT)) {
        return CLIENT_ERR;
    }

    int result;
    if (publication->phase == POST_PUBLISH_PACKAGE) {
        result = blob_put_file(
            cli, &publication->package_hash, publication->file,
            &publication->package_hash, &publication->request
        );
    } else if (publication->phase == POST_PUBLISH_FEED) {
        HashT label;
        feed_page_label(&label, publication->page.page_number);
        result = blob_put(
            cli, &label, publication->ciphertext.b,
            publication->ciphertext.size, &publication->feed_hash, &publication->request
        );
    } else {
        HashT label;
        account_header_label(&label);
        result = blob_put(
            cli, &label, publication->account_ciphertext.b,
            publication->account_ciphertext.size, &publication->account_hash,
            &publication->request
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
    bool rollover = current->size == FEED_PAGE_MAX_POSTS;
    if (rollover &&
        (current->page_number == UINT64_MAX ||
         feed_find_page(&cli->feed, current->page_number + 1))) {
        return CLIENT_ERR;
    }

    // Build private staging first; failures before queuing leave the live feed untouched.
    uint64_t page_number = rollover ? current->page_number + 1 : current->page_number;
    if (feed_page_init(&publication->page, page_number) != FEED_PAGE_OK ||
        (!rollover && feed_page_append_posts(
            &publication->page, current->posts, current->size * POST_SIZE
        ) != FEED_PAGE_OK) ||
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

    if (rollover) {
        Buffer* header = &publication->account_ciphertext;
        capacity = ENCRYPTED_ACCOUNT_HEADER_SIZE;
        header->b = buffer_pool_pop(&cli->pool, &capacity);
        header->cap = (uint32_t)capacity;
        if (!header->b) {
            post_publish_destroy(cli, publication);
            return CLIENT_ERR;
        }

        AccountHeader account = cli->account;
        account.current_feed_page = publication->page.page_number;
        int rewritten = rewrite_account_header(
            header->b, cli->username, cli->account_key_envelope, &account
        );
        sodium_memzero(&account, sizeof(account));
        if (rewritten != 0 || feed_reserve_page(&cli->feed) != FEED_PAGE_OK) {
            post_publish_destroy(cli, publication);
            return CLIENT_ERR;
        }
        // Preserve this ciphertext across retries, including a lost storage acknowledgement.
        header->size = ENCRYPTED_ACCOUNT_HEADER_SIZE;
        Hasher hasher = new_hasher();
        hash_update(&hasher, header->b, header->size);
        publication->account_hash = hash_finalize(&hasher);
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
    Buffer* buffers[] = {&publication->ciphertext, &publication->account_ciphertext};
    for (size_t i = 0; i < 2; i++) {
        if (buffers[i]->b) {
            sodium_memzero(buffers[i]->b, buffers[i]->cap);
            buffer_pool_push(&cli->pool, buffers[i]->b, buffers[i]->cap);
        }
    }
    sodium_memzero(publication, sizeof(*publication));
}
