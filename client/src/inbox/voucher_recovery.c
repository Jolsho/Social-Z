/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "client.h"
#include "inbox/voucher_page_pass.h"
#include "inbox/voucher_recovery.h"
#include "blob/blob_get.h"
#include "blob/blob_put.h"
#include "networking/context.h"
#include "networking/dispatch.h"
#include <sodium.h>
#include <stdlib.h>

typedef struct VoucherRecoveryLoad {
    EncryptedBlobLoad blob;
    HashT label;
    Buffer plaintext;
    uint32_t max_size;
    int result;
    VoucherRecoveryRead ready;
    void* context;
} VoucherRecoveryLoad;

void voucher_recovery_label(HashT* label) {
    static const uint8_t name[] = "sz/voucher-recovery";
    Hasher hash = new_hasher();
    hash_update(&hash, name, sizeof(name) - 1);
    *label = hash_finalize(&hash);
}

static void write_number(uint8_t* bytes, uint64_t number, size_t size) {
    while (size) {
        bytes[--size] = (uint8_t)number;
        number >>= 8;
    }
}

static uint64_t read_number(const uint8_t* bytes, size_t size) {
    uint64_t number = 0;
    for (size_t i = 0; i < size; i++) {
        number = (number << 8) | bytes[i];
    }
    return number;
}

static size_t write_page(
    uint8_t* bytes, const HashT* feed_id, uint64_t number, uint64_t first_post_number,
    const uint8_t* const* posts, size_t count
) {
    // Both page fields and the count are big-endian. Only digests follow this header.
    memcpy(bytes, feed_id->b, HASH_SIZE);
    write_number(bytes + HASH_SIZE, number, 8);
    write_number(bytes + HASH_SIZE + 8, first_post_number, 8);
    write_number(bytes + HASH_SIZE + 16, count, 2);

    uint8_t* hashes = bytes + VOUCHER_RECOVERY_PAGE_HEADER;
    for (size_t i = 0; i < count; i++) {
        memcpy(hashes + i * HASH_SIZE, posts[i] + POST_PACKAGE_LABEL_OFFSET, HASH_SIZE);
    }
    return VOUCHER_RECOVERY_PAGE_HEADER + count * HASH_SIZE;
}

int parse_voucher_recovery_page(
    const Buffer* journal, size_t* offset, VoucherRecoveryPage* page
) {
    size_t remaining = journal->size - *offset;
    if (remaining < VOUCHER_RECOVERY_PAGE_HEADER) {
        return CLIENT_ERR;
    }

    const uint8_t* bytes = journal->b + *offset;
    page->count = (uint16_t)read_number(bytes + HASH_SIZE + 16, 2);
    if (!page->count || page->count > (remaining - VOUCHER_RECOVERY_PAGE_HEADER) / HASH_SIZE) {
        return CLIENT_ERR;
    }

    memcpy(page->feed_id.b, bytes, HASH_SIZE);
    page->number = read_number(bytes + HASH_SIZE, 8);
    page->first_post_number = read_number(bytes + HASH_SIZE + 8, 8);
    page->hashes = bytes + VOUCHER_RECOVERY_PAGE_HEADER;
    *offset += VOUCHER_RECOVERY_PAGE_HEADER + page->count * HASH_SIZE;
    return CLIENT_OK;
}

int voucher_recovery_checkpoint(struct Client* cli, FeedPostSave* save) {
    VoucherPagePass* pass = save->context;
    Buffer* journal = &pass->journal;
    Buffer* ciphertext = &save->checkpoint_ciphertext;
    const HashT* feed_id = &cli->feeds.items[save->feed_index].id;
    bool rollover = save->directory_ciphertext.b != NULL;
    size_t prefix = save->previous_duplicates;
    size_t total = journal->size + save->saved_count * HASH_SIZE +
        (prefix ? 2 : 1) * VOUCHER_RECOVERY_PAGE_HEADER;
    assert(total <= journal->cap);
    if (buffer_ensure_min_cap(
            &cli->pool, ciphertext, (uint32_t)encrypted_blob_size(total)
        ) != CLIENT_OK) {
        return CLIENT_ERR;
    }

    size_t offset = journal->size;
    if (prefix) {
        offset += write_page(journal->b + offset, feed_id, save->page_number - 1,
                             UINT64_MAX, save->posts, prefix);
    }
    write_page(journal->b + offset, feed_id, save->page_number,
               rollover ? post_get_number(save->page.posts) : UINT64_MAX,
               save->posts + prefix, save->saved_count - prefix);

    memcpy(ciphertext->b, journal->b, total);
    ciphertext->size = (uint32_t)total;
    if (blob_encrypt_in_place(ciphertext, &cli->account.data_key, &save->checkpoint_hash) != CLIENT_OK) {
        ciphertext->size = 0;
        return CLIENT_ERR;
    }
    journal->size = (uint32_t)total;
    voucher_recovery_label(&save->checkpoint_label);
    return CLIENT_OK;
}

static int collect_plaintext(struct Client* cli, ContextID id, const uint8_t* bytes, size_t size) {
    VoucherRecoveryLoad* load = cli->net.states[id].context;
    Buffer* plaintext = &load->plaintext;
    if (size > load->max_size - plaintext->size ||
        (!plaintext->b && buffer_ensure_min_cap(
            &cli->pool, plaintext, (uint32_t)load->blob.total_size
        ) != CLIENT_OK)) {
        return CLIENT_ERR;
    }
    memcpy(plaintext->b + plaintext->size, bytes, size);
    plaintext->size += (uint32_t)size;
    return CLIENT_OK;
}

int voucher_recovery_read(
    struct Client* cli, const HashT* label, uint32_t max_size,
    VoucherRecoveryRead ready, void* context, ContextID* id
) {
    ContextID request = networker_new_context(&cli->net);
    if (!valid_id(request)) {
        return CLIENT_CONN_BUSY;
    }
    RequestContext* state = &cli->net.states[request];
    VoucherRecoveryLoad* load = calloc(1, sizeof(*load));
    if (!load) {
        networker_cleanup_done(&cli->net, request);
        return CLIENT_ERR;
    }

    load->label = *label;
    load->max_size = max_size;
    load->blob.max_size = encrypted_blob_size(max_size);
    load->blob.key = cli->account.data_key;
    load->result = CLIENT_ERR;
    load->ready = ready;
    load->context = context;
    state->handler_id = HANDLER_ID_VOUCHER_RECOVERY;
    state->context = load;
    *id = request;
    networker_start_sending(&cli->net, request);
    return CLIENT_OK;
}

int voucher_recovery_send(struct Client* cli, ContextID id) {
    VoucherRecoveryLoad* load = cli->net.states[id].context;
    networker_stop_sending(&cli->net, id);
    return blob_send_get(cli, id, &cli->keys.pub, &load->label);
}

int voucher_recovery_response(
    struct Client* cli, ContextID id, uint8_t* bytes, uint64_t size, uint64_t* consumed
) {
    *consumed = size;
    VoucherRecoveryLoad* load = cli->net.states[id].context;
    int result = cli->net.states[id].state == CON_RECEIVING
        ? encrypted_blob_read(cli, id, &load->blob, bytes, size, collect_plaintext)
        : CLIENT_ERR;
    if (result != CLIENT_OK) {
        load->result = result;
        networker_close_context(&cli->net, id);
    }
    return result;
}

CleanupResult voucher_recovery_cleanup(struct Client* cli, ContextID id) {
    VoucherRecoveryLoad* load = cli->net.states[id].context;
    encrypted_blob_clear(cli, id, &load->blob);
    load->ready(cli, &load->plaintext, load->result, load->context);
    if (load->plaintext.b) {
        sodium_memzero(load->plaintext.b, load->plaintext.size);
        buffer_pool_push(&cli->pool, load->plaintext.b, load->plaintext.cap);
    }
    free(load);
    return CLEANUP_DONE;
}
