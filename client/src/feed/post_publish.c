/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "client.h"
#include "feed/post_publish.h"
#include "blob/blob_put.h"
#include "feed/feed_page_requests.h"
#include "networking/context.h"
#include "networking/dispatch.h"
#include "feed/feed_directory_requests.h"
#include "feed/feed_page_codec.h"
#include "crypto/encrypted_blob.h"
#include "sz_common/hash.h"
#include "sz_client/limits.h"
#include <assert.h>
#include <stdlib.h>
#include <sodium.h>

static int prepare_publication_upload(struct Client* cli, PostPublication* publication) {
    BlobRequest blob = {.owner = cli->keys.pub};
    if (publication->phase == POST_PUBLISH_PACKAGE) {
        blob.label = publication->package_label;
        blob.ciphertext_hash = publication->package_hash;
        blob.ciphertext_size = cli->fs.sessions[publication->file].size;
    } else if (publication->phase == POST_PUBLISH_FEED) {
        blob.label = publication->feed_label;
        blob.ciphertext_hash = publication->feed_hash;
        blob.ciphertext_size = publication->ciphertext.size;
    } else {
        feed_directory_label(&blob.label);
        blob.ciphertext_hash = publication->directory_hash;
        blob.ciphertext_size = publication->directory_ciphertext.size;
    }

    publication->upload = (Request){.kind = REQUEST_BLOB_PUT, .data.blob = blob};
    publication->upload_offset = 0;
    publication->read_ready = false;
    return sign_blob_request(&publication->upload, &cli->keys.priv) == 0
        ? CLIENT_OK : CLIENT_ERR;
}

static void restore_publication_file(struct Client* cli, PostPublication* publication) {
    FileSession* file = &cli->fs.sessions[publication->file];
    file->on_ready = publication->file_ready;
    file->context = publication->file_context;
    file->buffer = NULL;
}

CleanupResult post_publish_cleanup(struct Client* cli, ContextID id) {
    if (cli->net.states[id].send_owner == BUFFER_FILESYSTEM) {
        return CLEANUP_WAIT;
    }
    PostPublication* publication = cli->net.states[id].context;
    if (publication->phase == POST_PUBLISH_PACKAGE) {
        restore_publication_file(cli, publication);
    }
    if (publication->phase == POST_PUBLISH_DONE) {
        Buffer* buffers[] = {&publication->ciphertext, &publication->directory_ciphertext};
        for (size_t i = 0; i < 2; i++) {
            if (buffers[i]->b) {
                sodium_memzero(buffers[i]->b, buffers[i]->cap);
                buffer_pool_push(&cli->pool, buffers[i]->b, buffers[i]->cap);
                *buffers[i] = (Buffer){0};
            }
        }
    }

    // Failed attempts retain staging. Nothing accesses publication after this callback.
    publication->request = 0;
    publication->ready(cli, publication, publication->result, publication->context);
    return CLEANUP_DONE;
}

static void publication_file_read_callback(struct Client* cli, StorageID file, void* context) {
    PostPublication* publication = context;
    ContextID id = publication->request;
    RequestContext* state = &cli->net.states[id];
    state->send_owner = BUFFER_CLIENT;
    if (state->state == CON_CLOSING) {
        // The read has returned its buffer, so cancellation can finish cleanup now.
        post_publish_cleanup(cli, id);
        networker_cleanup_done(&cli->net, id);
        return;
    }

    size_t expected = publication->upload.data.blob.ciphertext_size - publication->upload_offset;
    if (expected > 64 * 1024) {
        expected = 64 * 1024;
    }
    if (cli->fs.sessions[file].result != STORAGE_OK ||
        cli->net.send_buffers[id].size != expected) {
        networker_cancel_request(&cli->net, id);
        return;
    }
    publication->read_ready = true;
}

static void borrow_publication_file(struct Client* cli, PostPublication* publication) {
    FileSession* file = &cli->fs.sessions[publication->file];
    publication->file_ready = file->on_ready;
    publication->file_context = file->context;
    file->on_ready = publication_file_read_callback;
    file->context = publication;
}

int post_publish_retry(struct Client* cli, PostPublication* publication) {
    if (!cli->logged_in || publication->request ||
        (publication->phase != POST_PUBLISH_PACKAGE &&
         publication->phase != POST_PUBLISH_FEED && publication->phase != POST_PUBLISH_DIRECTORY)) {
        return CLIENT_ERR;
    }
    FileSession* file = &cli->fs.sessions[publication->file];
    if (publication->phase == POST_PUBLISH_PACKAGE &&
        (file->state != FS_IDLE || !file->readable || file->canceled ||
         !file->size || file->size > SZ_PACKAGE_CIPHERTEXT_MAX)) {
        return CLIENT_ERR;
    }
    if (prepare_publication_upload(cli, publication) != CLIENT_OK) {
        return CLIENT_ERR;
    }

    ContextID id = networker_new_context(&cli->net);
    if (!valid_id(id)) {
        return CLIENT_CONN_BUSY;
    }
    publication->request = id;
    publication->result = CLIENT_ERR;
    cli->net.states[id].handler_id = HANDLER_ID_POST_PUBLISH;
    cli->net.states[id].context = publication;
    if (publication->phase == POST_PUBLISH_PACKAGE) {
        borrow_publication_file(cli, publication);
    }
    networker_start_sending(&cli->net, id);
    return CLIENT_OK;
}

int post_publish_send_next(struct Client* cli, ContextID id) {
    PostPublication* publication = cli->net.states[id].context;
    StorageID file = publication->phase == POST_PUBLISH_PACKAGE ? publication->file : 0;
    const uint8_t* bytes = NULL;
    if (!file) {
        bytes = publication->phase == POST_PUBLISH_FEED
            ? publication->ciphertext.b : publication->directory_ciphertext.b;
    }
    return blob_upload_write_next(
        cli, id, &publication->upload, bytes, file,
        &publication->upload_offset, &publication->read_ready
    );
}

int post_publish_handle_response(
    struct Client* cli, ContextID id, uint8_t* bytes,
    uint64_t size, uint64_t* consumed
) {
    *consumed = size;
    RequestContext* state = &cli->net.states[id];
    PostPublication* publication = state->context;
    BlobPutStatus status;
    if (state->state != CON_RECEIVING ||
        parse_blob_put_response(&status, bytes, size) != 0 || status != BLOB_PUT_STORED) {
        networker_close_context(&cli->net, id);
        return CLIENT_ERR;
    }

    if (publication->phase == POST_PUBLISH_DIRECTORY) {
        publication->phase = POST_PUBLISH_FEED;
    } else if (publication->phase == POST_PUBLISH_FEED) {
        publication->phase = POST_PUBLISH_PACKAGE;
        borrow_publication_file(cli, publication);
    } else {
        restore_publication_file(cli, publication);

        // All remote writes are acknowledged. Only now expose the staged page locally.
        // Rollover reserved capacity before sending, so this final move cannot allocate.
        Feed* feed = &cli->feeds.items[publication->feed_index];
        uint64_t number = publication->page.page_number;
        int stored = feed_store_page(feed, &publication->page);
        assert(stored == FEED_PAGE_OK);
        cli->feeds.directory.entries[publication->feed_index].current_page_number = number;
        feed->current_page_number = number;
        publication->phase = POST_PUBLISH_DONE;
    }

    if (publication->phase != POST_PUBLISH_DONE) {
        // Reuse the context, waiting for the previous host-held send copy before the next PUT.
        state->request_started = false;
        if (prepare_publication_upload(cli, publication) == CLIENT_OK) {
            networker_start_sending(&cli->net, id);
        } else {
            networker_close_context(&cli->net, id);
        }
        return CLIENT_PARSE_DONE;
    }

    publication->result = CLIENT_PARSE_DONE;
    networker_close_context(&cli->net, id);
    return CLIENT_PARSE_DONE;
}

int post_publish(
    struct Client* cli, PostPublication* publication, StorageID prepared,
    const HashT* feed_id, const uint8_t post[POST_SIZE],
    PostPublishCallback ready, void* context
) {
    assert(publication->phase == POST_PUBLISH_EMPTY && ready);
    if (!cli->logged_in || !prepared || prepared >= FS_SESSION_CAP || !feed_id || !post ||
        cli->feeds.directory.size >
            (CRYPT_RECORD_MAX - FEED_DIRECTORY_HEADER_SIZE) / FEED_DIRECTORY_ENTRY_SIZE) {
        return CLIENT_ERR;
    }
    Feed* feed = feed_collection_find(&cli->feeds, feed_id);
    if (!feed) {
        return CLIENT_ERR;
    }
    size_t feed_index = (size_t)(feed - cli->feeds.items);
    FileSession* file = &cli->fs.sessions[prepared];
    FeedPage* current = feed_find_page(
        feed, cli->feeds.directory.entries[feed_index].current_page_number
    );
    if (!current || file->state != FS_IDLE || !file->readable ||
        file->mode != STORAGE_CREATE || file->canceled ||
        !file->size || file->size > SZ_PACKAGE_CIPHERTEXT_MAX ||
        memcmp(post + POST_ORIGIN_OFFSET, cli->keys.pub.b, KEY_SIZE) != 0 ||
        memcmp(post + POST_PACKAGE_HASH_OFFSET, file->name.b, HASH_SIZE) != 0) {
        return CLIENT_ERR;
    }
    bool rollover = current->size == FEED_PAGE_MAX_POSTS;
    if (rollover &&
        (current->page_number == UINT64_MAX ||
         feed_find_page(feed, current->page_number + 1))) {
        return CLIENT_ERR;
    }

    // Build private staging first; failures before queuing leave the live feed untouched.
    uint64_t page_number = rollover ? current->page_number + 1 : current->page_number;
    if (feed_page_init(&publication->page, page_number) != FEED_PAGE_OK) {
        return CLIENT_ERR;
    }
    publication->page.next_post_number = current->next_post_number;
    if ((!rollover && feed_page_append_posts(
            &publication->page, current->posts, current->size * POST_SIZE
        ) != FEED_PAGE_OK) ||
        feed_page_append_new_post(&publication->page, post) != FEED_PAGE_OK) {
        post_publish_destroy(cli, publication);
        return CLIENT_ERR;
    }

    // Derive the label from the feed ID and the assigned big-endian number, excluding the domain NUL.
    uint8_t* entry = publication->page.posts + (publication->page.size - 1) * POST_SIZE;
    static const uint8_t domain[] = "sz/post-package";
    Hasher hasher = new_hasher();
    hash_update(&hasher, domain, sizeof(domain) - 1);
    hash_update(&hasher, feed_id->b, HASH_SIZE);
    hash_update(&hasher, entry + POST_NUMBER_OFFSET, 8);
    publication->package_label = hash_finalize(&hasher);
    memcpy(entry + POST_PACKAGE_LABEL_OFFSET, publication->package_label.b, HASH_SIZE);

    size_t capacity = encrypted_blob_size(
        FEED_PAGE_HEADER_SIZE + publication->page.size * POST_SIZE
    );
    Buffer* ciphertext = &publication->ciphertext;
    ciphertext->b = buffer_pool_pop(&cli->pool, &capacity);
    ciphertext->cap = (uint32_t)capacity;
    size_t written;
    if (!ciphertext->b || marshal_feed_page(
            ciphertext->b, ciphertext->cap, &written, &publication->page, feed_id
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
        FeedDirectory directory = cli->feeds.directory;
        directory.entries = malloc(directory.size * sizeof(*directory.entries));
        if (!directory.entries) {
            post_publish_destroy(cli, publication);
            return CLIENT_ERR;
        }
        memcpy(directory.entries, cli->feeds.directory.entries,
               directory.size * sizeof(*directory.entries));
        directory.entries[feed_index].current_page_number = publication->page.page_number;

        // The directory snapshot is uploaded first; live metadata stays unchanged until success.
        Buffer* header = &publication->directory_ciphertext;
        size_t plaintext_size = FEED_DIRECTORY_HEADER_SIZE +
            directory.size * FEED_DIRECTORY_ENTRY_SIZE;
        capacity = encrypted_blob_size(plaintext_size);
        header->b = buffer_pool_pop(&cli->pool, &capacity);
        header->cap = (uint32_t)capacity;
        int marshaled = header->b ? marshal_feed_directory(
            header->b, header->cap, &written, &directory
        ) : FEED_DIRECTORY_ERR;
        feed_directory_destroy(&directory);
        if (marshaled != FEED_DIRECTORY_OK || feed_reserve_page(feed) != FEED_PAGE_OK) {
            post_publish_destroy(cli, publication);
            return CLIENT_ERR;
        }
        header->size = (uint32_t)written;
        if (blob_encrypt_in_place(
                header, &cli->account.data_key, &publication->directory_hash
            ) != CLIENT_OK) {
            post_publish_destroy(cli, publication);
            return CLIENT_ERR;
        }
    }

    publication->phase = rollover ? POST_PUBLISH_DIRECTORY : POST_PUBLISH_FEED;
    publication->feed_index = feed_index;
    feed_page_label(
        &publication->feed_label, feed_id, publication->page.page_number
    );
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
    Buffer* buffers[] = {&publication->ciphertext, &publication->directory_ciphertext};
    for (size_t i = 0; i < 2; i++) {
        if (buffers[i]->b) {
            sodium_memzero(buffers[i]->b, buffers[i]->cap);
            buffer_pool_push(&cli->pool, buffers[i]->b, buffers[i]->cap);
        }
    }
    sodium_memzero(publication, sizeof(*publication));
}
