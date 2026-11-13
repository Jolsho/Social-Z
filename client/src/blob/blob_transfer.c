/*
 * Copyright (c) 2026 Jolsho
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */
#include "client.h"
#include "blob/blob_transfer.h"
#include "networking/context.h"
#include "sz_common/hash.h"
#include "sz_common/requests/requests.h"
#include <stdlib.h>

int read_blob_stream_header(BlobStreamHeader* header, const uint8_t** bytes, size_t* size) {
    while (header->received < sizeof(header->bytes)) {
        size_t limit = header->received < BLOB_GET_RESPONSE_SIZE
                     ? BLOB_GET_RESPONSE_SIZE : sizeof(header->bytes);
        size_t take = limit - header->received;
        if (take > *size) {
            take = *size;
        }
        memcpy(header->bytes + header->received, *bytes, take);
        header->received += take;
        *bytes += take;
        *size -= take;
        if (header->received < limit) {
            return CLIENT_OK;
        }

        if (limit == BLOB_GET_RESPONSE_SIZE) {
            BlobGetStatus status;
            if (parse_blob_get_response(&status, header->bytes, limit) == 0) {
                if (*size) {
                    return CLIENT_ERR;
                }
                return status == BLOB_GET_PENDING ? CLIENT_PENDING : CLIENT_NOT_FOUND;
            }
            const uint8_t success[] = {0, 1, 0, REQUEST_BLOB_GET, 0, 0};
            if (memcmp(header->bytes, success, sizeof(success)) != 0) {
                return CLIENT_ERR;
            }
        }
    }

    return parse_blob_get_header(&header->hash, &header->size, header->bytes,
                                 sizeof(header->bytes)) == 0 ? CLIENT_PARSE_DONE : CLIENT_ERR;
}

void blob_discard_partial(struct Client* cli, ContextID id, BlobTransfer* transfer) {
    if (!transfer->active) {
        return;
    }

    StoreItem* item = ht_lookup(&cli->blob_store.table, &transfer->hash);
    if (item && item->context == id && item->received < item->size) {
        store_erase_item(&cli->blob_store, &transfer->hash);
    }
    transfer->active = false;
}

int parse_blob(
    struct Client* cli,
    ContextID id,
    BlobTransfer* transfer,
    uint8_t* b,
    uint64_t len,
    BlobSlice* slice
) {
    if (!valid_id(id)) {
        return CLIENT_INVALID_ID;
    }
    if (!cli || !b) {
        return CLIENT_ERR;
    }
    if (!transfer->active && len == BLOB_GET_RESPONSE_SIZE) {
        // These terminal lookup outcomes are valid only before any blob chunks have arrived.
        BlobGetStatus status;
        if (parse_blob_get_response(&status, b, (size_t)len) == 0) {
            return status == BLOB_GET_PENDING ? CLIENT_PENDING : CLIENT_NOT_FOUND;
        }
    }
    if (len < HASH_SIZE) {
        return CLIENT_SMALL_BUFFER;
    }

    HashT h;
    memcpy(&h, b, HASH_SIZE);
    b += HASH_SIZE;
    len -= HASH_SIZE;
    if (transfer->active && !hash_is_equal(&transfer->hash, &h)) {
        return CLIENT_ERR;
    }

    StoreItem* item = store_get_item(&cli->blob_store, &h);
    if (item && transfer->max_size && item->size > transfer->max_size) {
        return CLIENT_ERR;
    }
    if (item && item->received == item->size) {
        if (slice) {
            *slice = (BlobSlice){item->b, item->size, item->size};
        }
        transfer->hash = h;
        transfer->active = false;
        return CLIENT_PARSE_DONE;
    }
    if (item && (!transfer->active || item->context != id)) {
        return CLIENT_CONN_BUSY;
    }

    if (!item) {
        if (transfer->active) {
            transfer->active = false;
            return CLIENT_ERR;
        }
        if (len < sizeof(uint64_t)) {
            return CLIENT_SMALL_BUFFER;
        }

        uint64_t size;
        memcpy(&size, b, sizeof(size));
        b += sizeof(size);
        len -= sizeof(size);
        if (!size || size > SIZE_MAX || size > cli->blob_store.mem_max || len > size ||
            (transfer->max_size && size > transfer->max_size)) {
            return CLIENT_ERR;
        }

        BufferPool* pool = size <= cli->pool.buckets[BUFFER_BUCKETS - 1].buffer_size
                         ? &cli->pool : NULL;
        size_t capacity = (size_t)size;
        uint8_t* owned = pool ? buffer_pool_pop(pool, &capacity) : malloc(capacity);
        if (!owned) {
            return CLIENT_ERR;
        }

        item = store_assign_item(&cli->blob_store, &h, owned, size, pool);
        if (!item) {
            if (pool) {
                buffer_pool_push(pool, owned, capacity);
            } else {
                free(owned);
            }
            return CLIENT_ERR;
        }
        item->received = 0;
        item->context = id;
        transfer->hash = h;
        transfer->active = true;
    } else if (!len) {
        return CLIENT_SMALL_BUFFER;
    }

    if (len > item->size - item->received) {
        store_erase_item(&cli->blob_store, &h);
        transfer->active = false;
        return CLIENT_ERR;
    }

    if (slice) {
        *slice = (BlobSlice){b, (size_t)len, item->size};
    }
    memcpy(item->b + item->received, b, (size_t)len);
    item->received += len;
    if (item->received < item->size) {
        return CLIENT_OK;
    }

    // All chunks are assembled; hash the entire blob, not this response's payload.
    Hasher hasher = new_hasher();
    hash_update(&hasher, item->b, (size_t)item->size);
    HashT actual = hash_finalize(&hasher);
    transfer->active = false;
    if (!hash_is_equal(&h, &actual)) {
        store_erase_item(&cli->blob_store, &h);
        return CLIENT_ERR;
    }
    return CLIENT_PARSE_DONE;
}
