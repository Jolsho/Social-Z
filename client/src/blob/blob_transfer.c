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

    StoreItem* item = ht_lookup(&cli->blob_store.table, &transfer->header.hash);
    if (item && item->context == id && item->received < item->size) {
        store_erase_item(&cli->blob_store, &transfer->header.hash);
    }
    transfer->active = false;
}

int parse_blob(
    struct Client* cli,
    ContextID id,
    BlobTransfer* transfer,
    const uint8_t* bytes,
    uint64_t size
) {
    if (!valid_id(id)) {
        return CLIENT_INVALID_ID;
    }
    if (!cli || !bytes || size > SIZE_MAX) {
        return CLIENT_ERR;
    }

    BlobStreamHeader* header = &transfer->header;
    size_t length = (size_t)size;
    if (!transfer->active) {
        int result = read_blob_stream_header(header, &bytes, &length);
        if (result != CLIENT_PARSE_DONE) {
            return result;
        }
        if (header->size > SIZE_MAX || header->size > cli->blob_store.mem_max ||
            length > header->size) {
            return CLIENT_ERR;
        }
    }

    StoreItem* item = store_get_item(&cli->blob_store, &header->hash);
    if (transfer->active) {
        if (!item || item->context != id) {
            transfer->active = false;
            return CLIENT_ERR;
        }
    } else if (item) {
        if (item->size != header->size) {
            return CLIENT_ERR;
        }
        return item->received == item->size ? CLIENT_PARSE_DONE : CLIENT_CONN_BUSY;
    } else {
        size = header->size;
        BufferPool* pool = size <= cli->pool.buckets[BUFFER_BUCKETS - 1].buffer_size
                         ? &cli->pool : NULL;
        size_t capacity = (size_t)size;
        uint8_t* owned = pool ? buffer_pool_pop(pool, &capacity) : malloc(capacity);
        if (!owned) {
            return CLIENT_ERR;
        }

        item = store_assign_item(&cli->blob_store, &header->hash, owned, size, pool);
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
        transfer->active = true;
    }

    if (length > item->size - item->received) {
        blob_discard_partial(cli, id, transfer);
        return CLIENT_ERR;
    }

    memcpy(item->b + item->received, bytes, length);
    item->received += length;
    if (item->received < item->size) {
        return CLIENT_OK;
    }

    // The cache entry becomes readable only after the whole ciphertext matches.
    Hasher hasher = new_hasher();
    hash_update(&hasher, item->b, (size_t)item->size);
    HashT actual = hash_finalize(&hasher);
    transfer->active = false;
    if (!hash_is_equal(&header->hash, &actual)) {
        store_erase_item(&cli->blob_store, &header->hash);
        return CLIENT_ERR;
    }
    return CLIENT_PARSE_DONE;
}
