/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "client.h"
#include "feed/feed_post_save.h"
#include "feed/feed_page_requests.h"
#include "feed/feed_page_codec.h"
#include "feed/feed_directory_requests.h"
#include "blob/blob_get.h"
#include "blob/blob_put.h"
#include "networking/context.h"
#include "networking/dispatch.h"
#include <assert.h>
#include <stdlib.h>
#include <sodium.h>

static void release_feed_post_staging(struct Client* cli, FeedPostSave* save) {
    feed_page_destroy(&save->page);
    Buffer* buffers[] = {&save->ciphertext, &save->directory_ciphertext, &save->checkpoint_ciphertext};
    for (size_t i = 0; i < sizeof(buffers) / sizeof(*buffers); i++) {
        Buffer* buffer = buffers[i];
        if (buffer->b) {
            sodium_memzero(buffer->b, buffer->cap);
            buffer_pool_push(&cli->pool, buffer->b, buffer->cap);
            *buffer = (Buffer){0};
        }
    }
    sodium_memzero(save->post, sizeof(save->post));
    save->posts = NULL;
    save->post_view = NULL;
}

void feed_post_save_destroy(struct Client* cli, FeedPostSave* save) {
    assert(!save->request);
    release_feed_post_staging(cli, save);
    sodium_memzero(save, sizeof(*save));
}

CleanupResult feed_post_cleanup(struct Client* cli, ContextID id) {
    FeedPostSave* save = cli->net.states[id].context;
    encrypted_blob_clear(cli, id, &save->load);
    save->request = 0;
    if (save->phase == FEED_POST_DONE) {
        // Release owned resources before calling back; the callback may destroy the operation itself.
        release_feed_post_staging(cli, save);
    }
    save->ready(cli, save, save->result, save->context);
    return CLEANUP_DONE;
}

static void finish_feed_post_save(struct Client* cli, ContextID id) {
    FeedPostSave* save = cli->net.states[id].context;
    Feed* feed = &cli->feeds.items[save->feed_index];
    if (save->page.posts) {
        // Capacity was reserved before sending. A fetched duplicate page is also safe to cache here.
        int stored = feed_store_page(feed, &save->page);
        assert(stored == FEED_PAGE_OK);
    }
    feed->current_page_number = save->page_number;
    cli->feeds.directory.entries[save->feed_index].current_page_number = save->page_number;
    save->phase = FEED_POST_DONE;
    save->result = CLIENT_PARSE_DONE;
    networker_close_context(&cli->net, id);
}

static bool page_contains_post(const FeedPage* page, const uint8_t* post) {
    // The voucher digest is the saved package label for a received post.
    const uint8_t* label = post + POST_PACKAGE_LABEL_OFFSET;
    for (size_t i = 0; i < page->size; i++) {
        const uint8_t* saved = page->posts + i * POST_SIZE + POST_PACKAGE_LABEL_OFFSET;
        if (memcmp(saved, label, HASH_SIZE) == 0) {
            return true;
        }
    }
    return false;
}

static int prepare_feed_post_write(struct Client* cli, FeedPostSave* save, const FeedPage* current) {
    Feed* feed = &cli->feeds.items[save->feed_index];
    uint64_t number = current->page_number;
    bool rollover = false;
    FeedPage draft = {0};
    int result = CLIENT_ERR;
    size_t processed = 0;
    size_t previous_duplicates = 0;

    for (; processed < save->post_count; processed++) {
        const uint8_t* post = save->posts[processed];
        if (page_contains_post(draft.posts ? &draft : current, post)) {
            continue;
        }
        if (draft.size == FEED_PAGE_MAX_POSTS) {
            break;
        }
        if (!draft.posts) {
            rollover = current->size == FEED_PAGE_MAX_POSTS;
            if (rollover) {
                if (number == UINT64_MAX || feed_find_page(feed, number + 1)) {
                    goto done;
                }
                number++;
                previous_duplicates = processed;
            }
            if (feed_page_init(&draft, number) != FEED_PAGE_OK) {
                goto done;
            }
            draft.next_post_number = current->next_post_number;
            if (!rollover && feed_page_append_posts(
                    &draft, current->posts, current->size * POST_SIZE
                ) != FEED_PAGE_OK) {
                goto done;
            }
        }
        if (feed_page_append_new_post(&draft, post) != FEED_PAGE_OK) {
            goto done;
        }
    }

    if (!draft.posts) {
        if (save->page.posts && feed_reserve_page(feed) != FEED_PAGE_OK) {
            return CLIENT_ERR;
        }
        save->saved_count = processed;
        save->duplicate = true;
        save->phase = FEED_POST_DONE;
        return CLIENT_OK;
    }

    size_t written;
    size_t capacity = encrypted_blob_size(FEED_PAGE_HEADER_SIZE + draft.size * POST_SIZE);
    if (buffer_ensure_min_cap(&cli->pool, &save->ciphertext, (uint32_t)capacity) != CLIENT_OK ||
        marshal_feed_page(save->ciphertext.b, save->ciphertext.cap, &written, &draft, &feed->id)
            != FEED_PAGE_OK) {
        goto done;
    }
    save->ciphertext.size = (uint32_t)written;
    if (blob_encrypt_in_place(&save->ciphertext, &cli->account.data_key, &save->page_hash)
        != CLIENT_OK) {
        goto done;
    }

    if (rollover) {
        // Snapshot metadata without advancing the live directory before both PUTs are acknowledged.
        FeedDirectory directory = cli->feeds.directory;
        directory.entries = malloc(directory.size * sizeof(*directory.entries));
        if (!directory.entries) {
            goto done;
        }
        memcpy(directory.entries, cli->feeds.directory.entries,
               directory.size * sizeof(*directory.entries));
        directory.entries[save->feed_index].current_page_number = number;
        capacity = encrypted_blob_size(FEED_DIRECTORY_HEADER_SIZE +
                                       directory.size * FEED_DIRECTORY_ENTRY_SIZE);
        Buffer* buffer = &save->directory_ciphertext;
        int marshaled = buffer_ensure_min_cap(&cli->pool, buffer, (uint32_t)capacity) == CLIENT_OK
            ? marshal_feed_directory(buffer->b, buffer->cap, &written, &directory)
            : FEED_DIRECTORY_ERR;
        feed_directory_destroy(&directory);
        if (marshaled != FEED_DIRECTORY_OK) {
            goto done;
        }
        buffer->size = (uint32_t)written;
        if (blob_encrypt_in_place(buffer, &cli->account.data_key, &save->directory_hash) != CLIENT_OK) {
            goto done;
        }
    }
    if ((rollover || !feed_find_page(feed, number)) && feed_reserve_page(feed) != FEED_PAGE_OK) {
        goto done;
    }

    // Before this point a preparation failure can rebuild from the unchanged current page.
    // After this point retries keep the exact staged page and encrypted bytes, without appending again.
    feed_page_destroy(&save->page);
    save->page = draft;
    draft = (FeedPage){0};
    save->page_number = number;
    save->saved_count = processed;
    save->previous_duplicates = previous_duplicates;
    save->phase = save->checkpoint ? FEED_POST_CHECKPOINT
        : rollover ? FEED_POST_DIRECTORY : FEED_POST_PAGE;
    result = CLIENT_OK;

done:
    feed_page_destroy(&draft);
    return result;
}

int feed_post_save_retry(struct Client* cli, FeedPostSave* save) {
    if (!cli || !cli->logged_in || !save || save->request ||
        save->phase < FEED_POST_PREPARE || save->phase > FEED_POST_PAGE) {
        return CLIENT_ERR;
    }
    ContextID id = networker_new_context(&cli->net);
    if (!valid_id(id)) {
        return CLIENT_CONN_BUSY;
    }
    save->request = id;
    save->result = CLIENT_ERR;
    save->upload_offset = save->reply_size = 0;
    cli->net.states[id].handler_id = HANDLER_ID_FEED_POST;
    cli->net.states[id].context = save;
    networker_start_sending(&cli->net, id);
    return CLIENT_OK;
}

int feed_post_save_batch(
    struct Client* cli, FeedPostSave* save, const HashT* feed_id,
    const uint8_t* const* posts, size_t count, FeedPostCheckpoint checkpoint,
    FeedPostCallback ready, void* context
) {
    if (!cli || !cli->logged_in || !save || save->phase != FEED_POST_EMPTY ||
        !feed_id || !posts || !count || !ready || cli->feeds.directory.size >
            (CRYPT_RECORD_MAX - FEED_DIRECTORY_HEADER_SIZE) / FEED_DIRECTORY_ENTRY_SIZE) {
        return CLIENT_ERR;
    }
    Feed* feed = feed_collection_find(&cli->feeds, feed_id);
    if (!feed) {
        return CLIENT_ERR;
    }
    save->phase = FEED_POST_PREPARE;
    save->feed_index = (size_t)(feed - cli->feeds.items);
    save->page_number = cli->feeds.directory.entries[save->feed_index].current_page_number;
    save->posts = posts;
    save->post_count = count;
    save->checkpoint = checkpoint;
    save->ready = ready;
    save->context = context;
    int result = feed_post_save_retry(cli, save);
    if (result != CLIENT_OK) {
        feed_post_save_destroy(cli, save);
    }
    return result;
}

int feed_post_save(
    struct Client* cli, FeedPostSave* save, const HashT* feed_id, const uint8_t post[POST_SIZE],
    FeedPostCallback ready, void* context
) {
    if (!post) {
        return CLIENT_ERR;
    }
    int result = feed_post_save_batch(cli, save, feed_id, &post, 1, NULL, ready, context);
    if (result == CLIENT_OK) {
        // The first sender runs on a later poll. Single-post callers can release their input now.
        memcpy(save->post, post, POST_SIZE);
        save->post_view = save->post;
        save->posts = &save->post_view;
    }
    return result;
}

int feed_post_send_next(struct Client* cli, ContextID id) {
    FeedPostSave* save = cli->net.states[id].context;
    Feed* feed = &cli->feeds.items[save->feed_index];
    if (save->phase == FEED_POST_PREPARE) {
        const FeedPage* current = save->page.posts ? &save->page
            : feed_find_page(feed, save->page_number);
        if (!current) {
            save->phase = FEED_POST_LOAD;
        } else if (prepare_feed_post_write(cli, save, current) != CLIENT_OK) {
            return CLIENT_ERR;
        }
        if (save->phase == FEED_POST_DONE) {
            finish_feed_post_save(cli, id);
            return CLIENT_OK;
        }
    }
    if (save->phase == FEED_POST_LOAD) {
        // Reuse this pooled buffer for plaintext while loading, then for encrypted upload bytes.
        if (buffer_ensure_min_cap(&cli->pool, &save->ciphertext,
                                  (uint32_t)encrypted_blob_size(FEED_PAGE_MAX_SIZE)) != CLIENT_OK) {
            return CLIENT_ERR;
        }
        save->ciphertext.size = 0;
        save->load.key = cli->account.data_key;
        save->load.max_size = encrypted_blob_size(FEED_PAGE_MAX_SIZE);
        HashT label;
        feed_page_label(&label, &feed->id, save->page_number);
        networker_stop_sending(&cli->net, id);
        return blob_send_get(cli, id, &cli->keys.pub, &label);
    }

    bool checkpoint = save->phase == FEED_POST_CHECKPOINT;
    if (checkpoint && !save->checkpoint_ciphertext.size && save->checkpoint(cli, save) != CLIENT_OK) {
        return CLIENT_ERR;
    }

    bool directory = save->phase == FEED_POST_DIRECTORY;
    Buffer* source = checkpoint ? &save->checkpoint_ciphertext
        : directory ? &save->directory_ciphertext : &save->ciphertext;
    if (!cli->net.states[id].request_started) {
        save->upload = (Request){.kind = REQUEST_BLOB_PUT, .data.blob = {
            .owner = cli->keys.pub, .ciphertext_size = source->size,
            .ciphertext_hash = checkpoint ? save->checkpoint_hash
                : directory ? save->directory_hash : save->page_hash}};
        if (checkpoint) {
            save->upload.data.blob.label = save->checkpoint_label;
        } else if (directory) {
            feed_directory_label(&save->upload.data.blob.label);
        } else {
            feed_page_label(&save->upload.data.blob.label, &feed->id, save->page_number);
        }
        if (sign_blob_request(&save->upload, &cli->keys.priv) != 0) {
            return CLIENT_ERR;
        }
    }
    return blob_upload_write_next(cli, id, &save->upload, source->b, 0, &save->upload_offset, NULL);
}

static int received_feed_plaintext(struct Client* cli, ContextID id, const uint8_t* bytes, size_t size) {
    FeedPostSave* save = cli->net.states[id].context;
    if (size > FEED_PAGE_MAX_SIZE - save->ciphertext.size) {
        return CLIENT_ERR;
    }
    memcpy(save->ciphertext.b + save->ciphertext.size, bytes, size);
    save->ciphertext.size += (uint32_t)size;
    return CLIENT_OK;
}

int feed_post_handle_response(
    struct Client* cli, ContextID id, uint8_t* bytes, uint64_t size, uint64_t* consumed
) {
    *consumed = size;
    FeedPostSave* save = cli->net.states[id].context;
    RequestContext* state = &cli->net.states[id];
    if (state->state != CON_RECEIVING) {
        goto failed;
    }
    if (save->phase == FEED_POST_LOAD) {
        int result = encrypted_blob_read(cli, id, &save->load, bytes, size, received_feed_plaintext);
        if (result == CLIENT_OK) {
            return result;
        }
        if (result != CLIENT_PARSE_DONE) {
            save->result = result == CLIENT_NOT_FOUND || result == CLIENT_PENDING
                ? result : CLIENT_ERR;
            goto failed;
        }
        Feed* feed = &cli->feeds.items[save->feed_index];
        if (parse_feed_page(&save->page, save->ciphertext.b, save->ciphertext.size, &feed->id)
                != FEED_PAGE_OK || save->page.page_number != save->page_number) {
            feed_page_destroy(&save->page);
            goto failed;
        }
        encrypted_blob_clear(cli, id, &save->load);
        save->phase = FEED_POST_PREPARE;
    } else {
        if (size > sizeof(save->reply) - save->reply_size) {
            goto failed;
        }
        memcpy(save->reply + save->reply_size, bytes, (size_t)size);
        save->reply_size += (size_t)size;
        if (save->reply_size < sizeof(save->reply)) {
            return CLIENT_OK;
        }
        BlobPutStatus status;
        if (parse_blob_put_response(&status, save->reply, sizeof(save->reply)) != 0 ||
            status != BLOB_PUT_STORED) {
            goto failed;
        }
        if (save->phase == FEED_POST_PAGE) {
            finish_feed_post_save(cli, id);
            return CLIENT_PARSE_DONE;
        }
        bool checkpoint = save->phase == FEED_POST_CHECKPOINT;
        if (checkpoint) {
            Buffer* buffer = &save->checkpoint_ciphertext;
            buffer_pool_push(&cli->pool, buffer->b, buffer->cap);
            *buffer = (Buffer){0};
        }
        save->phase = checkpoint && save->directory_ciphertext.b ? FEED_POST_DIRECTORY : FEED_POST_PAGE;
    }

    // The next phase begins on a later poll, after the host returns the previous outgoing buffer.
    save->upload_offset = save->reply_size = 0;
    state->request_started = false;
    networker_start_sending(&cli->net, id);
    return CLIENT_PARSE_DONE;

failed:
    {
        int result = save->result;
        networker_close_context(&cli->net, id);
        return result;
    }
}

int feed_post_save_cancel(struct Client* cli, FeedPostSave* save) {
    return save->request ? client_cancel_request(cli, save->request) : CLIENT_ERR;
}
