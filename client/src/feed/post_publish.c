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
#include "account/account.h"
#include "feed/feed_page_codec.h"
#include "crypto/encrypted_blob.h"
#include "sz_common/hash.h"
#include "sz_client/limits.h"
#include <assert.h>
#include <sodium.h>

static int prepare_publication_upload(struct Client* cli, PostPublication* publication) {
    BlobRequest blob = {.owner = cli->keys.pub};
    if (publication->phase == POST_PUBLISH_PACKAGE) {
        blob.label = publication->package_hash;
        blob.ciphertext_hash = publication->package_hash;
        blob.ciphertext_size = cli->fs.sessions[publication->file].size;
    } else if (publication->phase == POST_PUBLISH_FEED) {
        blob.label = publication->feed_label;
        blob.ciphertext_hash = publication->feed_hash;
        blob.ciphertext_size = publication->ciphertext.size;
    } else {
        account_header_label(&blob.label);
        blob.ciphertext_hash = publication->account_hash;
        blob.ciphertext_size = publication->account_ciphertext.size;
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
        Buffer* buffers[] = {&publication->ciphertext, &publication->account_ciphertext};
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

int post_publish_retry(struct Client* cli, PostPublication* publication) {
    if (!cli->logged_in || publication->request ||
        (publication->phase != POST_PUBLISH_PACKAGE &&
         publication->phase != POST_PUBLISH_FEED && publication->phase != POST_PUBLISH_ACCOUNT)) {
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
        publication->file_ready = file->on_ready;
        publication->file_context = file->context;
        file->on_ready = publication_file_read_callback;
        file->context = publication;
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
            ? publication->ciphertext.b : publication->account_ciphertext.b;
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

    if (publication->phase == POST_PUBLISH_PACKAGE ||
        (publication->phase == POST_PUBLISH_FEED && publication->account_ciphertext.b)) {
        if (publication->phase == POST_PUBLISH_PACKAGE) {
            restore_publication_file(cli, publication);
            publication->phase = POST_PUBLISH_FEED;
        } else {
            publication->phase = POST_PUBLISH_ACCOUNT;
        }

        // Reuse this context for the next PUT. Polling waits if the host still owns its buffer.
        state->request_started = false;
        if (prepare_publication_upload(cli, publication) == CLIENT_OK) {
            networker_start_sending(&cli->net, id);
        } else {
            networker_close_context(&cli->net, id);
        }
        return CLIENT_PARSE_DONE; // Stops delivery for the acknowledged request, not the next PUT.
    }

    // All required writes succeeded; install staging before notifying the caller.
    uint64_t page_number = publication->page.page_number;
    if (feed_store_page(&cli->feed, &publication->page) != FEED_PAGE_OK) {
        networker_close_context(&cli->net, id);
        return CLIENT_ERR;
    }
    if (publication->phase == POST_PUBLISH_ACCOUNT) {
        cli->account.current_feed_page = page_number;
        cli->feed.current_page_number = page_number;
    }
    publication->phase = POST_PUBLISH_DONE;
    publication->result = CLIENT_PARSE_DONE;
    networker_close_context(&cli->net, id);
    return CLIENT_PARSE_DONE;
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
    feed_page_label(
        &publication->feed_label, &cli->feed.id, publication->page.page_number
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
    Buffer* buffers[] = {&publication->ciphertext, &publication->account_ciphertext};
    for (size_t i = 0; i < 2; i++) {
        if (buffers[i]->b) {
            sodium_memzero(buffers[i]->b, buffers[i]->cap);
            buffer_pool_push(&cli->pool, buffers[i]->b, buffers[i]->cap);
        }
    }
    sodium_memzero(publication, sizeof(*publication));
}
