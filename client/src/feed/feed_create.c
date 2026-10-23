/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "client.h"
#include "feed/feed_create.h"
#include "feed/feed_directory_requests.h"
#include "feed/feed_page_requests.h"
#include "feed/feed_page_codec.h"
#include "blob/blob_put.h"
#include "crypto/encrypted_blob.h"
#include "networking/context.h"
#include "networking/dispatch.h"
#include <assert.h>
#include <sodium.h>
#include <stdlib.h>

static int prepare_feed_creation_upload(struct Client* cli, FeedCreation* creation) {
    bool page = creation->phase == FEED_CREATE_PAGE;
    BlobRequest blob = {
        .owner = cli->keys.pub,
        .ciphertext_hash = page ? creation->page_hash : creation->directory_hash,
        .ciphertext_size = page ? creation->page_ciphertext.size : creation->directory_ciphertext.size,
    };
    if (page) {
        feed_page_label(&blob.label, &creation->entry.id, 0);
    } else {
        feed_directory_label(&blob.label);
    }

    creation->upload = (Request){.kind = REQUEST_BLOB_PUT, .data.blob = blob};
    creation->upload_offset = 0;
    return sign_blob_request(&creation->upload, &cli->keys.priv) == 0 ? CLIENT_OK : CLIENT_ERR;
}

void feed_create_destroy(struct Client* cli, FeedCreation* creation) {
    assert(!creation->request);
    Buffer* buffers[] = {&creation->page_ciphertext, &creation->directory_ciphertext};
    for (size_t i = 0; i < 2; i++) {
        if (buffers[i]->b) {
            sodium_memzero(buffers[i]->b, buffers[i]->cap);
            buffer_pool_push(&cli->pool, buffers[i]->b, buffers[i]->cap);
        }
    }
    feed_destroy(&creation->feed);
    *creation = (FeedCreation){0};
}

CleanupResult feed_create_cleanup(struct Client* cli, ContextID id) {
    FeedCreation* creation = cli->net.states[id].context;
    creation->request = 0;
    if (creation->phase == FEED_CREATE_DONE) {
        // Release successful staging before the callback, which may destroy this state.
        Buffer* buffers[] = {&creation->page_ciphertext, &creation->directory_ciphertext};
        for (size_t i = 0; i < 2; i++) {
            sodium_memzero(buffers[i]->b, buffers[i]->cap);
            buffer_pool_push(&cli->pool, buffers[i]->b, buffers[i]->cap);
            *buffers[i] = (Buffer){0};
        }
    }
    creation->ready(cli, creation, creation->result, creation->context);
    return CLEANUP_DONE;
}

int feed_create_retry(struct Client* cli, FeedCreation* creation) {
    if (!cli->logged_in || creation->request ||
        (creation->phase != FEED_CREATE_PAGE && creation->phase != FEED_CREATE_DIRECTORY)) {
        return CLIENT_ERR;
    }
    if (prepare_feed_creation_upload(cli, creation) != CLIENT_OK) {
        return CLIENT_ERR;
    }

    ContextID id = networker_new_context(&cli->net);
    if (!valid_id(id)) {
        return CLIENT_CONN_BUSY;
    }
    creation->request = id;
    creation->result = CLIENT_ERR;
    cli->net.states[id].handler_id = HANDLER_ID_FEED_CREATE;
    cli->net.states[id].context = creation;
    networker_start_sending(&cli->net, id);
    return CLIENT_OK;
}

int feed_create_cancel(struct Client* cli, FeedCreation* creation) {
    return creation->request ? client_cancel_request(cli, creation->request) : CLIENT_ERR;
}

int feed_create_send_next(struct Client* cli, ContextID id) {
    FeedCreation* creation = cli->net.states[id].context;
    Buffer* buffer = creation->phase == FEED_CREATE_PAGE
        ? &creation->page_ciphertext : &creation->directory_ciphertext;
    bool read_ready = false; // These small uploads use memory, never an asynchronous file read.
    return blob_upload_write_next(
        cli, id, &creation->upload, buffer->b, 0, &creation->upload_offset, &read_ready
    );
}

int feed_create_handle_response(
    struct Client* cli, ContextID id, uint8_t* bytes,
    uint64_t size, uint64_t* consumed
) {
    *consumed = size;
    FeedCreation* creation = cli->net.states[id].context;
    RequestContext* state = &cli->net.states[id];
    BlobPutStatus status;
    if (state->state != CON_RECEIVING ||
        parse_blob_put_response(&status, bytes, size) != 0 || status != BLOB_PUT_STORED) {
        networker_close_context(&cli->net, id);
        return CLIENT_ERR;
    }

    if (creation->phase == FEED_CREATE_DIRECTORY) {
        // Keep the saved reference visible even if page upload fails or the client restarts.
        // Reserved capacity makes these insertions independent of allocation failures.
        FeedCollection* feeds = &cli->feeds;
        size_t index = creation->index;
        size_t following = feeds->directory.size - index;
        memmove(feeds->items + index + 1, feeds->items + index, following * sizeof(Feed));
        memmove(feeds->directory.entries + index + 1, feeds->directory.entries + index,
                following * sizeof(FeedDirectoryEntry));
        feeds->items[index] = creation->feed;
        feeds->directory.entries[index] = creation->entry;
        feeds->directory.size++;
        creation->feed = (Feed){0};

        creation->phase = FEED_CREATE_PAGE;
        state->request_started = false;
        if (prepare_feed_creation_upload(cli, creation) == CLIENT_OK) {
            networker_start_sending(&cli->net, id);
        } else {
            networker_close_context(&cli->net, id);
        }
        return CLIENT_PARSE_DONE;
    }
    creation->phase = FEED_CREATE_DONE;
    creation->result = CLIENT_PARSE_DONE;
    networker_close_context(&cli->net, id);
    return CLIENT_PARSE_DONE;
}

int feed_create(
    struct Client* cli, FeedCreation* creation, FeedAudience audience,
    FeedCreateCallback ready, void* context
) {
    assert(creation && creation->phase == FEED_CREATE_EMPTY && ready);
    if (!cli || !cli->logged_in ||
        (audience != FEED_AUDIENCE_SELECTED && audience != FEED_AUDIENCE_ALL) ||
        cli->feeds.directory.size >=
            (CRYPT_RECORD_MAX - FEED_DIRECTORY_HEADER_SIZE) / FEED_DIRECTORY_ENTRY_SIZE) {
        return CLIENT_ERR;
    }

    do {
        randombytes_buf(creation->entry.id.b, HASH_SIZE);
    } while (feed_collection_find(&cli->feeds, &creation->entry.id));
    creation->entry.audience = audience;
    creation->feed.id = creation->entry.id;
    while (creation->index < cli->feeds.directory.size && memcmp(
            cli->feeds.directory.entries[creation->index].id.b, creation->entry.id.b, HASH_SIZE
        ) < 0) {
        creation->index++;
    }

    FeedPage page = {0};
    if (feed_collection_reserve(&cli->feeds) != FEED_DIRECTORY_OK ||
        feed_page_init(&page, 0) != FEED_PAGE_OK ||
        feed_store_page(&creation->feed, &page) != FEED_PAGE_OK) {
        feed_page_destroy(&page);
        goto fail;
    }

    // Build a separate directory snapshot; live membership remains unchanged until acknowledgement.
    FeedDirectory directory = {.size = cli->feeds.directory.size + 1};
    directory.entries = malloc(directory.size * sizeof(*directory.entries));
    if (!directory.entries) {
        goto fail;
    }
    for (size_t i = 0; i < directory.size; i++) {
        directory.entries[i] = i == creation->index ? creation->entry
            : cli->feeds.directory.entries[i - (i > creation->index)];
    }

    Buffer* buffers[] = {&creation->page_ciphertext, &creation->directory_ciphertext};
    size_t sizes[] = {
        FEED_PAGE_HEADER_SIZE,
        FEED_DIRECTORY_HEADER_SIZE + directory.size * FEED_DIRECTORY_ENTRY_SIZE,
    };
    int result = CLIENT_OK;
    // Page and directory snapshots share allocation and encryption, but retain separate hashes.
    for (size_t i = 0; i < 2; i++) {
        size_t capacity = encrypted_blob_size(sizes[i]);
        Buffer* buffer = buffers[i];
        buffer->b = buffer_pool_pop(&cli->pool, &capacity);
        buffer->cap = (uint32_t)capacity;
        size_t written;
        int marshaled = FEED_DIRECTORY_ERR;
        if (buffer->b) {
            marshaled = i == 0 ? marshal_feed_page(
                buffer->b, buffer->cap, &written, &creation->feed.pages[0], &creation->entry.id
            ) : marshal_feed_directory(buffer->b, buffer->cap, &written, &directory);
        }
        if (marshaled != 0) {
            result = CLIENT_ERR;
            break;
        }
        buffer->size = (uint32_t)written;
        HashT* hash = i == 0 ? &creation->page_hash : &creation->directory_hash;
        if (blob_encrypt_in_place(buffer, &cli->account.data_key, hash) != CLIENT_OK) {
            result = CLIENT_ERR;
            break;
        }
    }
    feed_directory_destroy(&directory);
    if (result != CLIENT_OK) {
        goto fail;
    }

    creation->phase = FEED_CREATE_DIRECTORY;
    creation->ready = ready;
    creation->context = context;
    result = feed_create_retry(cli, creation);
    if (result == CLIENT_OK) {
        return result;
    }
    feed_create_destroy(cli, creation);
    return result;

fail:
    feed_create_destroy(cli, creation);
    return CLIENT_ERR;
}
