/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "client.h"
#include "feed/recipient_page_requests.h"
#include "feed/recipient_save.h"
#include "inbox/inbox_requests.h"
#include "sz_common/hash.h"
#include <stdlib.h>

typedef struct InboxReplyPass {
    const InboxPage* page;
    size_t next;
    HashT loaded_feed;
    bool has_loaded_feed;
    ContextID request;
    InboxClock clock;
    InboxReplyPassCallback ready;
    void* context;
} InboxReplyPass;

static void finish_replies(struct Client* cli, InboxReplyPass* pass, int result) {
    InboxReplyPass finished = *pass;
    cli->inbox.reply_pass = NULL;
    free(pass);
    finished.ready(cli, finished.page, result, finished.context);
}

static void apply_next_reply(struct Client* cli, InboxReplyPass* pass);

static void recipients_loaded(struct Client* cli, ContextID id, int result, void* context) {
    (void)id;
    InboxReplyPass* pass = context;
    if (result != CLIENT_PARSE_DONE) {
        finish_replies(cli, pass, result);
        return;
    }

    // Revalidate the same reply with fresh time and contact state after the fetch.
    pass->has_loaded_feed = true;
    apply_next_reply(cli, pass);
}

static void reply_saved(struct Client* cli, ContextID id, int result, void* context) {
    (void)id;
    InboxReplyPass* pass = context;
    if (result != CLIENT_PARSE_DONE) {
        finish_replies(cli, pass, result);
        return;
    }

    ++pass->next;
    apply_next_reply(cli, pass);
}

static void apply_next_reply(struct Client* cli, InboxReplyPass* pass) {
    for (; pass->next < pass->page->size; ++pass->next) {
        const InboxRecord* record = &pass->page->messages[pass->next];
        if (record->kind != INBOX_FEED_REPLY) {
            continue;
        }

        HashT source;
        uint64_t now = pass->clock(pass->context);
        if (feed_invitation_reply_source(cli, &record->invitation, &record->feed_permission,
                                         now, &source) != CLIENT_OK) {
            continue;
        }

        int result;
        if (!pass->has_loaded_feed || !hash_is_equal(&pass->loaded_feed, &source)) {
            Feed* feed = feed_collection_find(&cli->feeds, &source);
            const FeedDirectoryEntry* entry = &cli->feeds.directory.entries[feed - cli->feeds.items];
            pass->loaded_feed = source;
            result = recipient_list_get(cli, entry, &feed->recipients, recipients_loaded, pass, &pass->request);
        } else {
            result = recipient_permission_save(cli, &source, &record->feed_permission,
                                               reply_saved, pass, &pass->request);
            if (result == CLIENT_PARSE_DONE) {
                continue; // Already present. There is no pending save callback.
            }
        }
        if (result != CLIENT_OK) {
            finish_replies(cli, pass, result);
        }
        return;
    }
    finish_replies(cli, pass, CLIENT_PARSE_DONE);
}

static void inbox_replies_fetched(struct Client* cli, ContextID id, const InboxPage* page,
                                  int result, void* context) {
    (void)id;
    InboxReplyPass* pass = context;
    if (result != CLIENT_PARSE_DONE) {
        finish_replies(cli, pass, result);
        return;
    }

    pass->page = page;
    apply_next_reply(cli, pass);
}

int inbox_get_page_with_replies(
    struct Client* cli, uint64_t before_block_id, uint32_t byte_limit,
    InboxClock clock, InboxReplyPassCallback ready, void* context
) {
    if (!cli || !clock || !ready) {
        return CLIENT_ERR;
    }
    if (cli->inbox.request || cli->inbox.reply_pass) {
        return CLIENT_CONN_BUSY;
    }

    InboxReplyPass* pass = calloc(1, sizeof(*pass));
    if (!pass) {
        return CLIENT_ERR;
    }
    pass->clock = clock;
    pass->ready = ready;
    pass->context = context;
    int result = inbox_get_page(cli, before_block_id, byte_limit, inbox_replies_fetched, pass, &pass->request);
    if (result == CLIENT_OK) {
        cli->inbox.reply_pass = pass;
    } else {
        free(pass);
    }
    return result;
}

int inbox_cancel_reply_pass(struct Client* cli) {
    if (!cli || !cli->inbox.reply_pass) {
        return CLIENT_INVALID_ID;
    }
    return client_cancel_request(cli, cli->inbox.reply_pass->request);
}
