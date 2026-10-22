/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "client.h"
#include "feed/feed_page_requests.h"
#include "blob/blob_get.h"
#include "blob/blob_put.h"
#include "crypto/encrypted_blob.h"
#include "blob/encrypted_blob_load.h"
#include "feed/feed_page_codec.h"
#include "networking/context.h"
#include "networking/dispatch.h"
#include "sz_common/hash.h"
#include <sodium.h>
#include <stdlib.h>

typedef struct FeedPageLoad {
    EncryptedBlobLoad blob;
    Buffer plaintext; // Owned staging bytes; feed-page parsing needs the complete plaintext.
    uint64_t page_number;
    Feed* destination; // Borrowed Feed stays stable even if its page vector grows.
} FeedPageLoad;

void feed_page_label(HashT* label, const HashT* feed_id, uint64_t page_number) {
    static const uint8_t prefix[] = "sz/feed-page";
    uint8_t index[8];
    for (size_t i = sizeof(index); i > 0; page_number >>= 8) {
        index[--i] = (uint8_t)page_number;
    }

    // Exclude the string terminator; the namespace separates feed labels from other blob types.
    Hasher hasher = new_hasher();
    hash_update(&hasher, prefix, sizeof(prefix) - 1);
    hash_update(&hasher, feed_id->b, HASH_SIZE);
    hash_update(&hasher, index, sizeof(index));
    *label = hash_finalize(&hasher);
}

CleanupResult feed_page_cleanup(struct Client* cli, ContextID id) {
    FeedPageLoad* load = cli->net.states[id].context;
    if (load) {
        encrypted_blob_clear(cli, id, &load->blob);
        if (load->plaintext.b) {
            sodium_memzero(load->plaintext.b, load->plaintext.cap);
            buffer_pool_push(&cli->pool, load->plaintext.b, load->plaintext.cap);
        }
        sodium_memzero(load, sizeof(*load));
        free(load);
    }

    return CLEANUP_DONE;
}

static int feed_page_plaintext(
    struct Client* cli,
    ContextID id,
    const uint8_t* bytes,
    size_t size
) {
    FeedPageLoad* load = cli->net.states[id].context;
    Buffer* plaintext = &load->plaintext;
    if (size > FEED_PAGE_MAX_SIZE - plaintext->size) {
        return CLIENT_ERR;
    }

    // Authenticated slices accumulate here until the whole ciphertext is verified.
    memcpy(plaintext->b + plaintext->size, bytes, size);
    plaintext->size += size;
    return CLIENT_OK;
}

int feed_page_put(
    struct Client* cli, const HashT* feed_id, const FeedPage* page, ContextID* id
) {
    if (!cli || !cli->logged_in || !feed_id || !page || !id ||
        page->size > page->cap || page->cap > FEED_PAGE_MAX_POSTS) {
        return CLIENT_ERR;
    }

    size_t plaintext_size = FEED_PAGE_HEADER_SIZE + page->size * POST_SIZE;
    size_t capacity = encrypted_blob_size(plaintext_size);
    Buffer buffer = {0};
    buffer.b = buffer_pool_pop(&cli->pool, &capacity);
    buffer.cap = (uint32_t)capacity;
    if (!buffer.b) {
        return CLIENT_ERR;
    }

    size_t written;
    int result = CLIENT_ERR;
    if (marshal_feed_page(buffer.b, buffer.cap, &written, page, feed_id) == FEED_PAGE_OK) {
        buffer.size = (uint32_t)written;
        HashT label;
        feed_page_label(&label, feed_id, page->page_number);
        result = blob_put_plaintext(cli, &label, &buffer, &cli->account.data_key, id);
    }
    // A successful queue moved the buffer into upload state. Errors retain it here.
    if (buffer.b) {
        sodium_memzero(buffer.b, buffer.cap);
        buffer_pool_push(&cli->pool, buffer.b, buffer.cap);
    }
    return result;
}

int feed_page_get(
    struct Client* cli,
    const Key* owner,
    const Key* key,
    uint64_t page_number,
    Feed* destination,
    ContextID* id
) {
    if (!cli || !owner || !key || !destination || !id) {
        return CLIENT_ERR;
    }

    ContextID context = networker_new_context(&cli->net);
    if (!valid_id(context)) {
        return CLIENT_CONN_BUSY;
    }
    // Prepare all operation state before handing the request to the asynchronous host.
    RequestContext* state = &cli->net.states[context];
    state->handler_id = HANDLER_ID_FEED_PAGE;
    FeedPageLoad* load = calloc(1, sizeof(*load));
    state->context = load;
    if (!load) {
        networker_close_context(&cli->net, context);
        return CLIENT_ERR;
    }

    load->blob.key = *key;
    load->page_number = page_number;
    load->destination = destination;
    if (buffer_ensure_min_cap(&cli->pool, &load->plaintext, FEED_PAGE_MAX_SIZE) != CLIENT_OK) {
        networker_close_context(&cli->net, context);
        return CLIENT_ERR;
    }

    *id = context;
    HashT label;
    feed_page_label(&label, &destination->id, page_number);
    return blob_send_get(cli, context, owner, &label);
}

int feed_page_handle_response(
    struct Client* cli, ContextID id, uint8_t* bytes,
    uint64_t size, uint64_t* consumed
) {
    *consumed = size;

    FeedPageLoad* load = cli->net.states[id].context;
    int result = encrypted_blob_read(cli, id, &load->blob, bytes, size, feed_page_plaintext);
    if (result == CLIENT_OK) {
        return result;
    }

    if (result == CLIENT_PARSE_DONE) {
        // Parse and check the requested page number before changing the live Feed.
        FeedPage page = {0};
        if (parse_feed_page(
                &page, load->plaintext.b, load->plaintext.size, &load->destination->id
            ) != FEED_PAGE_OK ||
            page.page_number != load->page_number ||
            feed_store_page(load->destination, &page) != FEED_PAGE_OK) {
            result = CLIENT_ERR;
        }
        // feed_store_page moves posts on success; otherwise this releases the rejected staging page.
        feed_page_destroy(&page);
    }

    networker_close_context(&cli->net, id);
    return result;
}
