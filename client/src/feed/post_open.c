/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "client.h"
#include "blob/blob_put.h"
#include "feed/feed_page_requests.h"
#include "feed/post_open.h"
#include "package/package_load.h"
#include <sodium.h>
#include <stdlib.h>

static PostView find_post(const FeedPage* page, uint64_t number) {
    for (size_t i = 0; i < page->size; i++) {
        PostView post = page->posts + i * POST_SIZE;
        if (post_get_number(post) == number) {
            return post;
        }
    }
    return NULL;
}

static void finish_post_open(
    struct Client* cli, PostOpen* operation, StorageID file, StorageResult result
) {
    PostOpenCallback ready = operation->ready;
    void* context = operation->context;
    feed_page_destroy(&operation->draft);
    *operation = (PostOpen){0};
    ready(cli, file, result, context);
}

static void stale_page_saved(struct Client* cli, ContextID id, int result, void* context) {
    (void)id;
    PostOpen* operation = context;
    Feed* feed = feed_collection_find(&cli->feeds, &operation->feed_id);
    bool saved = result == CLIENT_PARSE_DONE && feed &&
        feed_store_page(feed, &operation->draft) == FEED_PAGE_OK;
    finish_post_open(cli, operation, 0, saved ? STORAGE_NOT_FOUND : STORAGE_ERROR);
}

static void post_package_ready(struct Client* cli, StorageID id, void* context) {
    PostOpen* operation = context;
    FileSession* session = &cli->fs.sessions[id];
    bool file_open = session->state == FS_IDLE;
    if (session->result != STORAGE_NOT_FOUND || file_open) {
        StorageResult result = session->result;
        if (result == STORAGE_NOT_FOUND) {
            result = STORAGE_ERROR; // The rejected close still has a live session.
        }
        if (file_open) {
            // Package read/close calls attach their own callbacks after the open finishes.
            session->on_ready = NULL;
            session->context = NULL;
        }
        finish_post_open(cli, operation, file_open ? id : 0, result);
        return;
    }

    Feed* feed = feed_collection_find(&cli->feeds, &operation->feed_id);
    FeedPage* page = feed ? feed_find_page(feed, operation->page_number) : NULL;
    PostView post = page ? find_post(page, operation->post_number) : NULL;
    if (!post || memcmp(post + POST_PACKAGE_LABEL_OFFSET, operation->label.b, HASH_SIZE) != 0) {
        finish_post_open(cli, operation, 0, STORAGE_NOT_FOUND);
        return;
    }

    // Pack the remaining entries without changing their numbers or the next number.
    FeedPage* draft = &operation->draft;
    *draft = (FeedPage){
        .size = page->size - 1, .cap = page->size - 1,
        .page_number = page->page_number, .next_post_number = page->next_post_number,
    };
    if (draft->size) {
        draft->posts = malloc(draft->size * POST_SIZE);
        if (!draft->posts) {
            finish_post_open(cli, operation, 0, STORAGE_ERROR);
            return;
        }
        size_t prefix = (size_t)(post - page->posts);
        memcpy(draft->posts, page->posts, prefix);
        memcpy(draft->posts + prefix, post + POST_SIZE, draft->size * POST_SIZE - prefix);
    }
    if (feed_page_put(cli, &operation->feed_id, draft, &operation->request) != CLIENT_OK) {
        finish_post_open(cli, operation, 0, STORAGE_ERROR);
        return;
    }
    blob_put_on_complete(cli, operation->request, stale_page_saved, operation);
}

int post_open(
    struct Client* cli, PostOpen* operation, const HashT* feed_id,
    uint64_t page_number, uint64_t post_number, PackageFile* destination,
    PostOpenCallback ready, void* context
) {
    if (!cli || !cli->logged_in || !operation || operation->request || !feed_id ||
        !destination || destination->file || destination->blobs || !ready) {
        return CLIENT_ERR;
    }

    Feed* feed = feed_collection_find(&cli->feeds, feed_id);
    FeedPage* page = feed ? feed_find_page(feed, page_number) : NULL;
    PostView post = page ? find_post(page, post_number) : NULL;
    if (!post) {
        return CLIENT_NOT_FOUND;
    }

    *operation = (PostOpen){
        .feed_id = *feed_id, .page_number = page_number, .post_number = post_number,
        .ready = ready, .context = context,
    };
    HashT hash;
    Key key;
    post_get_package_label(post, &operation->label);
    post_get_package_hash(post, &hash);
    post_get_package_key(post, &key);
    int result = package_get_file(
        cli, &cli->keys.pub, &operation->label, &hash, &key,
        destination, post_package_ready, operation, &operation->request
    );
    sodium_memzero(&key, sizeof(key));
    if (result != CLIENT_OK) {
        *operation = (PostOpen){0};
    }
    return result;
}
