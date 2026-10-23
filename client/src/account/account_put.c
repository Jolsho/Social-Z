/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "client.h"
#include "account/account_put.h"
#include "blob/blob_put.h"
#include "sz_common/hash.h"
#include <sodium.h>

int account_header_put(struct Client* cli, const AccountHeader* header, ContextID* id) {
    if (!cli || !cli->logged_in || !header || !id ||
        sodium_memcmp(header->signing_seed.b, cli->account.signing_seed.b, KEY_SIZE) != 0 ||
        sodium_memcmp(header->data_key.b, cli->account.data_key.b, KEY_SIZE) != 0) {
        return CLIENT_ERR;
    }

    size_t capacity = ENCRYPTED_ACCOUNT_HEADER_SIZE;
    Buffer buffer = {0};
    buffer.b = buffer_pool_pop(&cli->pool, &capacity);
    buffer.cap = (uint32_t)capacity;
    if (!buffer.b) {
        return CLIENT_ERR;
    }

    int result = CLIENT_ERR;
    if (rewrite_account_header(
        buffer.b, cli->username, cli->account_key_envelope, header
    ) == 0) {
        // The account codec already encrypted both records; upload these bytes unchanged.
        buffer.size = ENCRYPTED_ACCOUNT_HEADER_SIZE;
        Hasher hasher = new_hasher();
        hash_update(&hasher, buffer.b, buffer.size);
        HashT hash = hash_finalize(&hasher), label;
        account_header_label(&label);
        result = blob_put_buffer(cli, &label, &buffer, &hash, &cli->pool, id);
    }

    if (buffer.b) {
        sodium_memzero(buffer.b, buffer.cap);
        buffer_pool_push(&cli->pool, buffer.b, buffer.cap);
    }
    return result;
}
