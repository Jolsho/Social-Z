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

    // Range loads reuse this reader and plaintext buffer; only staging receives intermediate pages.
    uint64_t last_page;
    RecipientList staging;
    RecipientList* list_destination; // Non-NULL selects a range load instead of one page.
    RecipientListCallback ready;
    void* context;
    int result;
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

        recipient_list_destroy(&load->staging);
        RecipientListCallback ready = load->ready;
        void* context = load->context;
        int result = load->result;
        sodium_memzero(load, sizeof(*load));
        free(load);

        if (ready) {
            ready(cli, id, result, context);
        }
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

    // Reuse storage between pages; acquire again only if the next page needs more space.
    size_t requested = (size_t)(load->blob.total_size -
        ENCRYPTED_BLOB_HEADER_SIZE - ENCRYPTED_CHUNK_OVERHEAD);
    if (requested > plaintext->cap) {
        if (plaintext->b) {
            sodium_memzero(plaintext->b, plaintext->cap);
            if (load->plaintext_pooled) {
                buffer_pool_push(&cli->pool, plaintext->b, plaintext->cap);
            } else {
                free(plaintext->b);
            }
        }
        *plaintext = (Buffer){0};
        size_t capacity = requested;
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

int recipient_list_get(
    struct Client* cli, const FeedDirectoryEntry* feed, RecipientList* destination,
    RecipientListCallback ready, void* context, ContextID* id
) {
    if (!cli || !cli->logged_in || !feed || !destination || !id ||
        feed->first_recipient_page > feed->current_recipient_page) {
        return CLIENT_ERR;
    }
    uint64_t following = feed->current_recipient_page - feed->first_recipient_page;
    if (following >= SIZE_MAX / sizeof(RecipientPage)) {
        return CLIENT_ERR;
    }

    ContextID request = networker_new_context(&cli->net);
    if (!valid_id(request)) {
        return CLIENT_CONN_BUSY;
    }
    cli->net.states[request].handler_id = HANDLER_ID_RECIPIENT_PAGE;
    RecipientPageLoad* load = calloc(1, sizeof(*load));
    cli->net.states[request].context = load;
    if (!load) {
        networker_close_context(&cli->net, request);
        return CLIENT_ERR;
    }
    load->staging.pages = calloc((size_t)following + 1, sizeof(RecipientPage));
    if (!load->staging.pages) {
        networker_close_context(&cli->net, request);
        return CLIENT_ERR;
    }

    load->blob.key = cli->account.data_key;
    load->blob.transfer.max_size = SZ_PACKAGE_CIPHERTEXT_MAX;
    load->feed_id = feed->id;
    load->page_number = feed->first_recipient_page;
    load->last_page = feed->current_recipient_page;
    load->list_destination = destination;
    load->ready = ready;
    load->context = context;
    load->result = CLIENT_ERR;
    *id = request;
    networker_start_sending(&cli->net, request);
    return CLIENT_OK;
}

int recipient_page_send_next(struct Client* cli, ContextID id) {
    RecipientPageLoad* load = cli->net.states[id].context;
    networker_stop_sending(&cli->net, id);
    HashT label;
    recipient_page_label(&label, &load->feed_id, load->page_number);
    return blob_send_get(cli, id, &cli->keys.pub, &label);
}

int recipient_page_handle_response(
    struct Client* cli, ContextID id, uint8_t* bytes, uint64_t size, uint64_t* consumed
) {
    *consumed = size;
    RecipientPageLoad* load = cli->net.states[id].context;
    int result = CLIENT_ERR;
    if (cli->net.states[id].state != CON_RECEIVING) {
        goto done;
    }
    result = encrypted_blob_read(cli, id, &load->blob, bytes, size, recipient_page_plaintext);
    if (result == CLIENT_OK) {
        return result;
    }

    bool empty_list = result == CLIENT_NOT_FOUND && load->list_destination &&
        load->page_number == 0 && load->last_page == 0;
    if (empty_list) {
        free(load->staging.pages);
        load->staging.pages = NULL;
        result = CLIENT_PARSE_DONE;
    } else if (result == CLIENT_PARSE_DONE) {
        // Check the requested index before the codec can replace the destination.
        uint64_t number = 0;
        Buffer* plaintext = &load->plaintext;
        if (plaintext->size >= RECIPIENT_PAGE_HEADER_SIZE) {
            for (size_t i = 4; i < 12; i++) {
                number = (number << 8) | plaintext->b[i];
            }
        }
        RecipientPage* page = load->list_destination
            ? &load->staging.pages[load->staging.size] : load->destination;
        if (plaintext->size < RECIPIENT_PAGE_HEADER_SIZE || number != load->page_number ||
            parse_recipient_page(page, plaintext->b, plaintext->size,
                                 &load->feed_id, &cli->keys.pub) != 0) {
            result = CLIENT_ERR;
        } else if (load->list_destination) {
            load->staging.size++;
        }
    }

    if (result == CLIENT_PARSE_DONE && load->list_destination) {
        if (load->page_number == load->last_page) {
            recipient_list_destroy(load->list_destination);
            *load->list_destination = load->staging;
            load->staging = (RecipientList){0};
        } else {
            // Schedule the next GET after this response ends and the host returns its send buffer.
            load->page_number++; // Compare before incrementing so UINT64_MAX never wraps.
            encrypted_blob_clear(cli, id, &load->blob);
            load->blob.key = cli->account.data_key;
            load->blob.transfer.max_size = SZ_PACKAGE_CIPHERTEXT_MAX;
            sodium_memzero(load->plaintext.b, load->plaintext.size);
            load->plaintext.size = 0;
            cli->net.states[id].request_started = false;
            networker_start_sending(&cli->net, id);
            return CLIENT_PARSE_DONE;
        }
    }

done:
    load->result = result;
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
