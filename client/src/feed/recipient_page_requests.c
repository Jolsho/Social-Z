/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "client.h"
#include "feed/recipient_page_requests.h"
#include "blob/blob_get.h"
#include "blob/blob_put.h"
#include "blob/encrypted_blob_load.h"
#include "networking/context.h"
#include "networking/dispatch.h"
#include "sz_client/limits.h"
#include "sz_common/hash.h"
#include <sodium.h>
#include <stdlib.h>

typedef struct RecipientPageLoad {
    EncryptedBlobLoad blob;
    Buffer plaintext;
    bool plaintext_pooled;
    HashT feed_id;
    uint64_t page_number;
    RecipientPage* destination; // Borrowed; retained bytes and parsed records belong to the client.
} RecipientPageLoad;

void recipient_page_label(HashT* label, const HashT* feed_id, uint64_t page_number) {
    static const uint8_t prefix[] = "sz/recipient-page";
    uint8_t index[8];
    for (size_t i = sizeof(index); i > 0; page_number >>= 8) {
        index[--i] = (uint8_t)page_number;
    }

    Hasher hasher = new_hasher();
    hash_update(&hasher, prefix, sizeof(prefix) - 1);
    hash_update(&hasher, feed_id->b, HASH_SIZE);
    hash_update(&hasher, index, sizeof(index));
    *label = hash_finalize(&hasher);
}

CleanupResult recipient_page_cleanup(struct Client* cli, ContextID id) {
    RecipientPageLoad* load = cli->net.states[id].context;
    if (load) {
        encrypted_blob_clear(cli, id, &load->blob);
        if (load->plaintext.b) {
            sodium_memzero(load->plaintext.b, load->plaintext.cap);
            if (load->plaintext_pooled) {
                buffer_pool_push(&cli->pool, load->plaintext.b, load->plaintext.cap);
            } else {
                free(load->plaintext.b);
            }
        }

        sodium_memzero(load, sizeof(*load));
        free(load);
    }
    return CLEANUP_DONE;
}

static int recipient_page_plaintext(
    struct Client* cli, ContextID id, const uint8_t* bytes, size_t size
) {
    RecipientPageLoad* load = cli->net.states[id].context;
    Buffer* plaintext = &load->plaintext;
    if (!size) {
        return CLIENT_OK;
    }

    if (!plaintext->b) {
        // Reserve once from the ciphertext size; additional chunks only reduce this upper bound.
        size_t capacity = (size_t)(load->blob.total_size -
            ENCRYPTED_BLOB_HEADER_SIZE - ENCRYPTED_CHUNK_OVERHEAD);
        size_t requested = capacity;
        plaintext->b = buffer_pool_pop(&cli->pool, &capacity);
        load->plaintext_pooled = plaintext->b != NULL;
        if (!plaintext->b) {
            capacity = requested;
            plaintext->b = malloc(capacity);
        }
        if (!plaintext->b) {
            return CLIENT_ERR;
        }
        plaintext->cap = (uint32_t)capacity;
    }
    if (size > plaintext->cap - plaintext->size) {
        return CLIENT_ERR;
    }

    memcpy(plaintext->b + plaintext->size, bytes, size);
    plaintext->size += (uint32_t)size;
    return CLIENT_OK;
}

int recipient_page_get(
    struct Client* cli, const HashT* feed_id, uint64_t page_number,
    RecipientPage* destination, ContextID* id
) {
    if (!cli || !cli->logged_in || !feed_id || !destination || !id) {
        return CLIENT_ERR;
    }

    ContextID context = networker_new_context(&cli->net);
    if (!valid_id(context)) {
        return CLIENT_CONN_BUSY;
    }
    cli->net.states[context].handler_id = HANDLER_ID_RECIPIENT_PAGE;
    RecipientPageLoad* load = calloc(1, sizeof(*load));
    cli->net.states[context].context = load;
    if (!load) {
        networker_close_context(&cli->net, context);
        return CLIENT_ERR;
    }
    load->blob.key = cli->account.data_key;
    load->blob.transfer.max_size = SZ_PACKAGE_CIPHERTEXT_MAX;
    load->feed_id = *feed_id;
    load->page_number = page_number;
    load->destination = destination;

    HashT label;
    recipient_page_label(&label, feed_id, page_number);
    *id = context;
    return blob_send_get(cli, context, &cli->keys.pub, &label);
}

int recipient_page_handle_response(
    struct Client* cli, ContextID id, uint8_t* bytes, uint64_t size, uint64_t* consumed
) {
    *consumed = size;
    RecipientPageLoad* load = cli->net.states[id].context;
    int result = encrypted_blob_read(cli, id, &load->blob, bytes, size, recipient_page_plaintext);
    if (result == CLIENT_OK) {
        return result;
    }

    if (result == CLIENT_PARSE_DONE) {
        // Check the requested index before the codec can replace the destination.
        uint64_t number = 0;
        Buffer* plaintext = &load->plaintext;
        if (plaintext->size >= RECIPIENT_PAGE_HEADER_SIZE) {
            for (size_t i = 4; i < 12; i++) {
                number = (number << 8) | plaintext->b[i];
            }
        }
        if (plaintext->size < RECIPIENT_PAGE_HEADER_SIZE || number != load->page_number ||
            parse_recipient_page(load->destination, plaintext->b, plaintext->size,
                                 &load->feed_id, &cli->keys.pub) != 0) {
            result = CLIENT_ERR;
        }
    }

    networker_close_context(&cli->net, id);
    return result;
}

int recipient_page_put(struct Client* cli, const RecipientPage* page, ContextID* id) {
    if (!cli || !cli->logged_in || !page || !id) {
        return CLIENT_ERR;
    }
    size_t plaintext_size = recipient_page_size(page);
    size_t requested = encrypted_blob_size(plaintext_size);
    if (!plaintext_size || !requested || requested > SZ_PACKAGE_CIPHERTEXT_MAX) {
        return CLIENT_ERR;
    }

    // The uploader takes the encrypted snapshot, never a borrow of the caller's records.
    size_t capacity = requested;
    Buffer buffer = {.b = buffer_pool_pop(&cli->pool, &capacity)};
    BufferPool* pool = buffer.b ? &cli->pool : NULL;
    if (!buffer.b) {
        capacity = requested;
        buffer.b = malloc(capacity);
    }
    buffer.cap = (uint32_t)capacity;
    if (!buffer.b) {
        return CLIENT_ERR;
    }

    size_t written;
    int result = CLIENT_ERR;
    if (marshal_recipient_page(buffer.b, buffer.cap, &written, page) == 0) {
        buffer.size = (uint32_t)written;
        HashT hash, label;
        recipient_page_label(&label, &page->feed_id, page->page_number);
        if (blob_encrypt_in_place(&buffer, &cli->account.data_key, &hash) == CLIENT_OK) {
            result = blob_put_buffer(cli, &label, &buffer, &hash, pool, id);
        }
    }

    if (buffer.b) {
        sodium_memzero(buffer.b, buffer.cap);
        if (pool) {
            buffer_pool_push(pool, buffer.b, buffer.cap);
        } else {
            free(buffer.b);
        }
    }
    return result;
}
