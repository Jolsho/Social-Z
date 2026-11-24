/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "client.h"
#include "blob/blob_put.h"
#include "feed/feed_page_codec.h"
#include "feed/feed_page_requests.h"
#include "feed/voucher_receive.h"
#include "inbox/voucher_page_pass.h"
#include "inbox/voucher_page_requests.h"
#include "inbox/voucher_recovery.h"
#include "networking/context.h"
#include <assert.h>
#include <sodium.h>
#include <stdlib.h>

typedef struct VoucherPost {
    HashT feed_id, hash;
    size_t position;
} VoucherPost;

static int compare_voucher_posts(const void* a, const void* b) {
    const VoucherPost* left = a;
    const VoucherPost* right = b;
    int feed = memcmp(left->feed_id.b, right->feed_id.b, HASH_SIZE);
    if (feed) {
        return feed;
    }
    return (left->position > right->position) - (left->position < right->position);
}

static void release_prepared_posts(VoucherPagePass* pass) {
    if (pass->post_bytes) {
        sodium_memzero(pass->post_bytes, pass->post_count * POST_SIZE);
        free(pass->post_bytes);
        pass->post_bytes = NULL;
    }
    free(pass->prepared);
    pass->prepared = NULL;
    free(pass->posts);
    pass->posts = NULL;
}

static void finish_pass(struct Client* cli, VoucherPagePass* pass, int result) {
    cli->voucher_pass = NULL;
    VoucherPagePassCallback ready = pass->ready;
    void* context = pass->context;
    if (pass->closing) {
        voucher_page_pass_destroy(cli, pass);
    } else if (pass->save.phase == FEED_POST_EMPTY) {
        release_prepared_posts(pass);
        if (!pass->saved_count) {
            free(pass->saved_hashes);
            pass->saved_hashes = NULL;
        }
    }
    ready(cli, pass, result, context);
}

static void page_pulled(
    struct Client* cli, ContextID id, const VoucherPage* page, int result, void* context
);

static void pull_voucher_page(struct Client* cli, VoucherPagePass* pass) {
    int result = voucher_inbox_get_page(
        cli, pass->before_block_id, pass->byte_limit, page_pulled, pass, &pass->request
    );
    if (result != CLIENT_OK) {
        finish_pass(cli, pass, result);
    }
}

static void recovery_cleared(struct Client* cli, ContextID id, int result, void* context) {
    (void)id;
    VoucherPagePass* pass = context;
    pass->request = 0;
    if (result != CLIENT_PARSE_DONE || pass->canceled) {
        finish_pass(cli, pass, CLIENT_ERR);
        return;
    }

    pass->clear_pending = false;
    sodium_memzero(pass->journal.b, pass->journal.size);
    pass->journal.size = 0;
    if (pass->recovering) {
        pass->recovering = false;
        pass->next = 0;
        free(pass->saved_hashes);
        pass->saved_hashes = NULL;
        pull_voucher_page(cli, pass);
    } else {
        finish_pass(cli, pass, pass->page_result);
    }
}

static int clear_recovery_record(struct Client* cli, VoucherPagePass* pass) {
    // A single zero byte represents an empty record. Clear with the same signed PUT as a checkpoint.
    pass->clear_pending = true;
    Buffer buffer = {0};
    if (buffer_ensure_min_cap(&cli->pool, &buffer, (uint32_t)encrypted_blob_size(1)) != CLIENT_OK) {
        return CLIENT_ERR;
    }
    buffer.b[0] = 0;
    buffer.size = 1;

    HashT label;
    voucher_recovery_label(&label);
    int result = blob_put_plaintext(cli, &label, &buffer, &cli->account.data_key, &pass->request);
    if (result == CLIENT_OK) {
        blob_put_on_complete(cli, pass->request, recovery_cleared, pass);
    } else {
        buffer_pool_push(&cli->pool, buffer.b, buffer.cap);
    }
    return result;
}

static void finish_acknowledgement(struct Client* cli, VoucherPagePass* pass) {
    if (pass->journal.size && pass->save.phase == FEED_POST_EMPTY && !pass->canceled) {
        int result = clear_recovery_record(cli, pass);
        if (result == CLIENT_OK) {
            return;
        }
        finish_pass(cli, pass, result);
    } else {
        finish_pass(cli, pass, pass->canceled ? CLIENT_ERR : pass->page_result);
    }
}

static void acknowledged(struct Client* cli, ContextID id, int result, void* context) {
    (void)id;
    VoucherPagePass* pass = context;
    pass->request = 0;
    if (result == CLIENT_PARSE_DONE) {
        pass->saved_count = 0;
        finish_acknowledgement(cli, pass);
    } else {
        finish_pass(cli, pass, result);
    }
}

static void acknowledge_saved(struct Client* cli, VoucherPagePass* pass) {
    if (!pass->saved_count) {
        finish_acknowledgement(cli, pass);
        return;
    }
    int result = voucher_inbox_acknowledge(
        cli, pass->saved_hashes, pass->saved_count, acknowledged, pass, &pass->request
    );
    if (result != CLIENT_OK) {
        finish_pass(cli, pass, result);
    }
}

static void recover_next_page(struct Client* cli, VoucherPagePass* pass);

static void recovery_page_failed(struct Client* cli, VoucherPagePass* pass, int result) {
    // Keep the entire record if any page could not be checked. A fresh pass can try again.
    pass->saved_count = 0;
    finish_pass(cli, pass, result);
}

static void repaired_page(struct Client* cli, ContextID id, int result, void* context) {
    (void)id;
    VoucherPagePass* pass = context;
    pass->request = 0;
    if (result == CLIENT_PARSE_DONE && !pass->canceled) {
        recover_next_page(cli, pass);
    } else {
        recovery_page_failed(cli, pass, CLIENT_ERR);
    }
}

static void recovered_page(struct Client* cli, Buffer* plaintext, int result, void* context) {
    VoucherPagePass* pass = context;
    pass->request = 0;
    if (pass->canceled || (result != CLIENT_NOT_FOUND && result != CLIENT_PARSE_DONE)) {
        recovery_page_failed(cli, pass, pass->canceled ? CLIENT_ERR : result);
        return;
    }

    VoucherRecoveryPage record;
    if (parse_voucher_recovery_page(&pass->journal, &pass->next, &record) != CLIENT_OK) {
        recovery_page_failed(cli, pass, CLIENT_ERR);
        return;
    }

    Feed* feed = feed_collection_find(&cli->feeds, &record.feed_id);
    if (result == CLIENT_NOT_FOUND) {
        if (feed && feed->current_page_number <= record.number && record.first_post_number != UINT64_MAX) {
            // The directory may already point here. Restore an empty rollover page before clearing.
            FeedPage empty = {.page_number = record.number, .next_post_number = record.first_post_number};
            result = feed_page_put(cli, &record.feed_id, &empty, &pass->request);
            if (result == CLIENT_OK) {
                blob_put_on_complete(cli, pass->request, repaired_page, pass);
            } else {
                recovery_page_failed(cli, pass, result);
            }
            return;
        }
    } else {
        FeedPage page = {0};
        if (parse_feed_page(&page, plaintext->b, plaintext->size, &record.feed_id) != FEED_PAGE_OK ||
            page.page_number != record.number) {
            feed_page_destroy(&page);
            recovery_page_failed(cli, pass, CLIENT_ERR);
            return;
        }
        uint32_t saved_before = pass->saved_count;
        for (size_t i = 0; i < record.count; i++) {
            const uint8_t* hash = record.hashes + i * HASH_SIZE;
            for (size_t j = 0; j < page.size; j++) {
                if (memcmp(page.posts + j * POST_SIZE + POST_PACKAGE_LABEL_OFFSET, hash, HASH_SIZE) == 0) {
                    memcpy(pass->saved_hashes[pass->saved_count++].b, hash, HASH_SIZE);
                    break;
                }
            }
        }
        if (feed && feed->current_page_number <= record.number && pass->saved_count > saved_before) {
            // A stored rollover page implies its directory write succeeded, even if its reply was lost.
            if (feed_store_page(feed, &page) != FEED_PAGE_OK) {
                feed_page_destroy(&page);
                recovery_page_failed(cli, pass, CLIENT_ERR);
                return;
            }
            feed->current_page_number = record.number;
            cli->feeds.directory.entries[feed - cli->feeds.items].current_page_number = record.number;
        }
        feed_page_destroy(&page);
    }
    recover_next_page(cli, pass);
}

static void recover_next_page(struct Client* cli, VoucherPagePass* pass) {
    if (pass->next == pass->journal.size) {
        acknowledge_saved(cli, pass);
        return;
    }

    size_t offset = pass->next;
    VoucherRecoveryPage record;
    if (parse_voucher_recovery_page(&pass->journal, &offset, &record) != CLIENT_OK) {
        recovery_page_failed(cli, pass, CLIENT_ERR);
        return;
    }
    HashT label;
    feed_page_label(&label, &record.feed_id, record.number);
    int result = voucher_recovery_read(
        cli, &label, FEED_PAGE_MAX_SIZE, recovered_page, pass, &pass->request
    );
    if (result != CLIENT_OK) {
        recovery_page_failed(cli, pass, result);
    }
}

static void recovery_loaded(struct Client* cli, Buffer* plaintext, int result, void* context) {
    VoucherPagePass* pass = context;
    pass->request = 0;
    if (pass->canceled) {
        finish_pass(cli, pass, CLIENT_ERR);
        return;
    }
    if (result == CLIENT_NOT_FOUND ||
        (result == CLIENT_PARSE_DONE && plaintext->size == 1 && plaintext->b[0] == 0)) {
        pull_voucher_page(cli, pass);
        return;
    }
    if (result != CLIENT_PARSE_DONE || !plaintext->size) {
        finish_pass(cli, pass, result == CLIENT_PARSE_DONE ? CLIENT_ERR : result);
        return;
    }

    size_t count = 0;
    for (size_t offset = 0; offset < plaintext->size;) {
        VoucherRecoveryPage record;
        if (parse_voucher_recovery_page(plaintext, &offset, &record) != CLIENT_OK ||
            record.count > PERMISSION_BATCH_MAX_COUNT - count) {
            finish_pass(cli, pass, CLIENT_ERR);
            return;
        }
        count += record.count;
    }
    pass->saved_hashes = malloc(count * sizeof(*pass->saved_hashes));
    if (!pass->saved_hashes) {
        finish_pass(cli, pass, CLIENT_ERR);
        return;
    }
    pass->journal = *plaintext;
    *plaintext = (Buffer){0};
    pass->recovering = true;
    recover_next_page(cli, pass);
}

static void save_next_feed_page(struct Client* cli, VoucherPagePass* pass);

static void post_saved(struct Client* cli, FeedPostSave* save, int result, void* context) {
    VoucherPagePass* pass = context;
    if (result == CLIENT_PARSE_DONE) {
        size_t end = pass->next + save->saved_count;
        for (; pass->next < end; pass->next++) {
            pass->saved_hashes[pass->saved_count++] = pass->prepared[pass->next].hash;
        }
        feed_post_save_destroy(cli, save);
    } else {
        // A rollover may already have stored its directory. Keep the exact write for retry.
        pass->stopped = true;
        pass->page_result = result;
    }

    if (pass->canceled) {
        finish_pass(cli, pass, CLIENT_ERR);
    } else if (pass->stopped) {
        acknowledge_saved(cli, pass);
    } else {
        save_next_feed_page(cli, pass);
    }
}

static void save_next_feed_page(struct Client* cli, VoucherPagePass* pass) {
    if (pass->next < pass->post_count) {
        const HashT* feed_id = &pass->prepared[pass->next].feed_id;
        size_t end = pass->next + 1;
        while (end < pass->post_count &&
               memcmp(pass->prepared[end].feed_id.b, feed_id->b, HASH_SIZE) == 0) {
            end++;
        }
        int result = feed_post_save_batch(
            cli, &pass->save, feed_id, pass->posts + pass->next, end - pass->next,
            voucher_recovery_checkpoint, post_saved, pass
        );
        if (result == CLIENT_OK) {
            return;
        }
        pass->page_result = result;
    }
    acknowledge_saved(cli, pass);
}

static void page_pulled(
    struct Client* cli, ContextID id, const VoucherPage* page, int result, void* context
) {
    (void)id;
    VoucherPagePass* pass = context;
    pass->request = 0;
    if (result != CLIENT_PARSE_DONE) {
        finish_pass(cli, pass, result);
        return;
    }

    pass->block_id = page->block.id;
    pass->has_older = page->has_older;
    // Reserve the entire ACK before saving anything, so every successful save can be tracked.
    uint64_t bytes = (uint64_t)page->size * HASH_SIZE;
    if (page->size > PERMISSION_BATCH_MAX_COUNT || bytes + HASH_BATCH_REQUEST_BASE_SIZE >
        cli->pool.buckets[BUFFER_BUCKETS - 1].buffer_size) {
        finish_pass(cli, pass, CLIENT_ERR);
        return;
    }
    if (page->size) {
        pass->saved_hashes = malloc((size_t)bytes);
        pass->prepared = malloc(page->size * sizeof(*pass->prepared));
        pass->post_bytes = malloc(page->size * POST_SIZE);
        pass->posts = malloc(page->size * sizeof(*pass->posts));
        uint32_t journal_cap = (uint32_t)(page->size * (VOUCHER_RECOVERY_PAGE_HEADER + HASH_SIZE));
        if (!pass->saved_hashes || !pass->prepared || !pass->post_bytes || !pass->posts ||
            buffer_ensure_min_cap(&cli->pool, &pass->journal, journal_cap) != CLIENT_OK) {
            finish_pass(cli, pass, CLIENT_ERR);
            return;
        }
    }
    for (size_t i = 0; i < page->size; i++) {
        const VoucherSubmission* packet = &page->vouchers[i];
        VoucherPost* entry = &pass->prepared[pass->post_count];
        uint8_t* post = pass->post_bytes + pass->post_count * POST_SIZE;
        int prepared = voucher_prepare_post(cli, &entry->feed_id, post, packet);
        if (prepared != CLIENT_OK) {
            if (pass->page_result == CLIENT_PARSE_DONE) {
                pass->page_result = prepared;
            }
            continue;
        }
        entry->position = pass->post_count;
        post_get_package_label(post, &entry->hash);
        pass->post_count++;
    }
    if (pass->post_count > 1) {
        qsort(pass->prepared, pass->post_count, sizeof(*pass->prepared), compare_voucher_posts);
    }
    for (size_t i = 0; i < pass->post_count; i++) {
        pass->posts[i] = pass->post_bytes + pass->prepared[i].position * POST_SIZE;
    }
    save_next_feed_page(cli, pass);
}

int voucher_page_pass_start(
    struct Client* cli, VoucherPagePass* pass, uint64_t before_block_id, uint32_t byte_limit,
    VoucherPagePassCallback ready, void* context
) {
    if (!cli || !cli->logged_in || !pass || pass->ready || !ready || byte_limit < INBOX_BLOCK_HEADER_SIZE) {
        return CLIENT_ERR;
    }
    if (cli->voucher_pass || cli->voucher_inbox.request) {
        return CLIENT_CONN_BUSY;
    }
    HashT label;
    voucher_recovery_label(&label);
    int result = voucher_recovery_read(
        cli, &label, VOUCHER_RECOVERY_MAX, recovery_loaded, pass, &pass->request
    );
    if (result == CLIENT_OK) {
        cli->voucher_pass = pass;
        pass->page_result = CLIENT_PARSE_DONE;
        pass->before_block_id = before_block_id;
        pass->byte_limit = byte_limit;
        pass->ready = ready;
        pass->context = context;
    }
    return result;
}

int voucher_page_pass_retry(struct Client* cli, VoucherPagePass* pass) {
    if (!cli || !pass || !pass->ready) {
        return CLIENT_ERR;
    }
    if (cli->voucher_pass || cli->voucher_inbox.request) {
        return CLIENT_CONN_BUSY;
    }

    int result;
    if (pass->saved_count) {
        result = voucher_inbox_acknowledge(
            cli, pass->saved_hashes, pass->saved_count, acknowledged, pass, &pass->request
        );
    } else if (pass->clear_pending) {
        result = clear_recovery_record(cli, pass);
    } else {
        result = feed_post_save_retry(cli, &pass->save);
        if (result == CLIENT_OK) {
            pass->page_result = CLIENT_PARSE_DONE;
        }
    }
    if (result == CLIENT_OK) {
        pass->canceled = false;
        cli->voucher_pass = pass;
    }
    return result;
}

int voucher_page_pass_cancel(struct Client* cli, VoucherPagePass* pass) {
    if (!cli || !pass || cli->voucher_pass != pass) {
        return CLIENT_ERR;
    }
    pass->canceled = true;
    return client_cancel_request(cli, pass->request ? pass->request : pass->save.request);
}

void voucher_page_pass_destroy(struct Client* cli, VoucherPagePass* pass) {
    assert(cli->voucher_pass != pass);
    feed_post_save_destroy(cli, &pass->save);
    release_prepared_posts(pass);
    free(pass->saved_hashes);
    if (pass->journal.b) {
        sodium_memzero(pass->journal.b, pass->journal.size);
        buffer_pool_push(&cli->pool, pass->journal.b, pass->journal.cap);
    }
    *pass = (VoucherPagePass){0};
}
