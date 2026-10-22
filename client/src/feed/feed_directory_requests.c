/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "client.h"
#include "feed/feed_directory_requests.h"
#include "blob/blob_get.h"
#include "blob/blob_put.h"
#include "blob/encrypted_blob_load.h"
#include "networking/context.h"
#include "networking/dispatch.h"
#include "sz_common/hash.h"
#include <sodium.h>
#include <stdlib.h>

typedef struct FeedDirectoryLoad {
    EncryptedBlobLoad blob;
    Buffer plaintext;
    FeedDirectory* destination; // Borrowed; the existing directory survives failed loads.
} FeedDirectoryLoad;

void feed_directory_label(HashT* label) {
    static const uint8_t prefix[] = "sz/feed-directory";
    Hasher hasher = new_hasher();
    hash_update(&hasher, prefix, sizeof(prefix) - 1);
    *label = hash_finalize(&hasher);
}

CleanupResult feed_directory_cleanup(struct Client* cli, ContextID id) {
    FeedDirectoryLoad* load = cli->net.states[id].context;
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

static int feed_directory_plaintext(
    struct Client* cli, ContextID id, const uint8_t* bytes, size_t size
) {
    FeedDirectoryLoad* load = cli->net.states[id].context;
    Buffer* plaintext = &load->plaintext;
    if (size > CRYPT_RECORD_MAX - plaintext->size) {
        return CLIENT_ERR;
    }

    // Keep authenticated slices provisional until the complete ciphertext hash is verified.
    memcpy(plaintext->b + plaintext->size, bytes, size);
    plaintext->size += size;
    return CLIENT_OK;
}

int feed_directory_get(
    struct Client* cli, FeedDirectory* destination, ContextID* id
) {
    if (!cli || !cli->logged_in || !destination || !id) {
        return CLIENT_ERR;
    }

    ContextID context = networker_new_context(&cli->net);
    if (!valid_id(context)) {
        return CLIENT_CONN_BUSY;
    }

    RequestContext* state = &cli->net.states[context];
    state->handler_id = HANDLER_ID_FEED_DIRECTORY;
    FeedDirectoryLoad* load = calloc(1, sizeof(*load));
    state->context = load;
    if (!load) {
        networker_close_context(&cli->net, context);
        return CLIENT_ERR;
    }

    load->blob.key = cli->account.data_key;
    load->blob.transfer.max_size = encrypted_blob_size(CRYPT_RECORD_MAX);
    load->destination = destination;
    if (buffer_ensure_min_cap(&cli->pool, &load->plaintext, CRYPT_RECORD_MAX) != CLIENT_OK) {
        networker_close_context(&cli->net, context);
        return CLIENT_ERR;
    }

    HashT label;
    feed_directory_label(&label);
    *id = context;
    return blob_send_get(cli, context, &cli->keys.pub, &label);
}

int feed_directory_put(
    struct Client* cli, const FeedDirectory* directory, ContextID* id
) {
    if (!cli || !cli->logged_in || !directory || !id ||
        directory->size > (CRYPT_RECORD_MAX - FEED_DIRECTORY_HEADER_SIZE) / FEED_DIRECTORY_ENTRY_SIZE) {
        return CLIENT_ERR;
    }

    size_t plaintext_size = FEED_DIRECTORY_HEADER_SIZE +
        directory->size * FEED_DIRECTORY_ENTRY_SIZE;
    size_t capacity = encrypted_blob_size(plaintext_size);
    Buffer buffer = {0};
    buffer.b = buffer_pool_pop(&cli->pool, &capacity);
    buffer.cap = (uint32_t)capacity;
    if (!buffer.b) {
        return CLIENT_ERR;
    }

    size_t written;
    int result = CLIENT_ERR;
    if (marshal_feed_directory(buffer.b, buffer.cap, &written, directory) == FEED_DIRECTORY_OK) {
        buffer.size = (uint32_t)written;
        HashT label;
        feed_directory_label(&label);
        result = blob_put_plaintext(cli, &label, &buffer, &cli->account.data_key, id);
    }

    // The uploader owns the snapshot only after a successful queue.
    if (buffer.b) {
        sodium_memzero(buffer.b, buffer.cap);
        buffer_pool_push(&cli->pool, buffer.b, buffer.cap);
    }
    return result;
}

int feed_directory_handle_response(
    struct Client* cli, ContextID id, uint8_t* bytes,
    uint64_t size, uint64_t* consumed
) {
    *consumed = size;
    FeedDirectoryLoad* load = cli->net.states[id].context;
    int result = encrypted_blob_read(
        cli, id, &load->blob, bytes, size, feed_directory_plaintext
    );
    if (result == CLIENT_OK) {
        return result;
    }

    if (result == CLIENT_PARSE_DONE && parse_feed_directory(
            load->destination, load->plaintext.b, load->plaintext.size
        ) != FEED_DIRECTORY_OK) {
        result = CLIENT_ERR;
    }

    networker_close_context(&cli->net, id);
    return result;
}
