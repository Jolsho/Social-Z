/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "client.h"
#include "feed/voucher_receive.h"
#include "inbox/voucher_page_pass.h"
#include "inbox/voucher_page_requests.h"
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

static void acknowledged(struct Client* cli, ContextID id, int result, void* context) {
    (void)id;
    VoucherPagePass* pass = context;
    pass->request = 0;
    if (result == CLIENT_PARSE_DONE) {
        pass->saved_count = 0;
        result = pass->page_result;
    }
    finish_pass(cli, pass, result);
}

static void acknowledge_saved(struct Client* cli, VoucherPagePass* pass) {
    if (!pass->saved_count) {
        finish_pass(cli, pass, pass->page_result);
        return;
    }
    int result = voucher_inbox_acknowledge(
        cli, pass->saved_hashes, pass->saved_count, acknowledged, pass, &pass->request
    );
    if (result != CLIENT_OK) {
        finish_pass(cli, pass, result);
    }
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
            post_saved, pass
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
    if (bytes + HASH_BATCH_REQUEST_BASE_SIZE >
        cli->pool.buckets[BUFFER_BUCKETS - 1].buffer_size) {
        finish_pass(cli, pass, CLIENT_ERR);
        return;
    }
    if (page->size) {
        pass->saved_hashes = malloc((size_t)bytes);
        pass->prepared = malloc(page->size * sizeof(*pass->prepared));
        pass->post_bytes = malloc(page->size * POST_SIZE);
        pass->posts = malloc(page->size * sizeof(*pass->posts));
        if (!pass->saved_hashes || !pass->prepared || !pass->post_bytes || !pass->posts) {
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
        entry->hash = hash_voucher(&packet->voucher);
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
    if (!cli || !pass || pass->ready || !ready) {
        return CLIENT_ERR;
    }
    if (cli->voucher_pass) {
        return CLIENT_CONN_BUSY;
    }
    int result = voucher_inbox_get_page(
        cli, before_block_id, byte_limit, page_pulled, pass, &pass->request
    );
    if (result == CLIENT_OK) {
        cli->voucher_pass = pass;
        pass->page_result = CLIENT_PARSE_DONE;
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
    *pass = (VoucherPagePass){0};
}
