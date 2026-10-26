/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#undef realloc
#undef calloc
#include "feed/feed.h"
#include <assert.h>
#include <stdlib.h>

static bool fail_resize;

void* feed_test_realloc(void* bytes, size_t size) {
    return fail_resize ? NULL : realloc(bytes, size);
}

void* feed_test_calloc(size_t count, size_t size) {
    return fail_resize ? NULL : calloc(count, size);
}

static void collection_lifecycle(void) {
    FeedDirectory directory = {.entries = calloc(2, sizeof(FeedDirectoryEntry)), .size = 2};
    assert(directory.entries);
    directory.entries[0] = (FeedDirectoryEntry){.id = {{1}}, .current_page_number = 7};
    directory.entries[1] = (FeedDirectoryEntry){.id = {{2}}, .current_page_number = 3,
        .first_recipient_page = 4, .current_recipient_page = 7};
    FeedCollection feeds = {0};
    assert(feed_collection_load(&feeds, &directory) == FEED_DIRECTORY_OK);
    assert(!directory.entries && !directory.size);
    HashT id = {{2}}, missing = {{3}};
    assert(feed_collection_find(&feeds, &id) == &feeds.items[1]);
    assert(feeds.items[1].current_page_number == 3 && !feeds.items[1].pages);
    assert(feeds.directory.entries[1].first_recipient_page == 4);
    assert(feeds.directory.entries[1].current_recipient_page == 7);
    assert(!feed_collection_find(&feeds, &missing));

    FeedDirectoryEntry* original_entries = feeds.directory.entries;
    Feed* original_items = feeds.items;
    fail_resize = true;
    assert(feed_collection_reserve(&feeds) == FEED_DIRECTORY_ERR);
    fail_resize = false;
    assert(feeds.items == original_items && feeds.directory.entries == original_entries);
    assert(feeds.directory.size == 2 && feeds.cap == 2);

    directory.entries = calloc(1, sizeof(*directory.entries));
    assert(directory.entries);
    directory.size = 1;
    Feed* original = feeds.items;
    fail_resize = true;
    assert(feed_collection_load(&feeds, &directory) == FEED_DIRECTORY_ERR);
    fail_resize = false;
    assert(feeds.items == original && feeds.directory.size == 2);
    assert(directory.entries && directory.size == 1);
    feed_directory_destroy(&directory);

    assert(feed_collection_load(&feeds, &directory) == FEED_DIRECTORY_OK);
    assert(!feeds.items && !feeds.directory.size);
    assert(!feeds.cap);
    feed_collection_destroy(&feeds);
}

int main(void) {
    collection_lifecycle();
    Feed feed = {.current_page_number = 7};
    FeedPage staging = {0};
    assert(!feed_find_page(&feed, 7));
    assert(feed_page_init(&staging, 7) == FEED_PAGE_OK);
    uint8_t post[POST_SIZE] = {0};
    uint32_t count = 1;
    memcpy(post + POST_BLOB_COUNT_OFFSET, &count, sizeof(count));
    assert(feed_page_append_posts(&staging, post, sizeof(post)) == FEED_PAGE_OK);
    FeedPage original = staging;

    fail_resize = true;
    assert(feed_store_page(&feed, &staging) == FEED_PAGE_ERR);
    assert(!feed.pages && !feed.size && !feed.cap);
    assert(memcmp(&staging, &original, sizeof(staging)) == 0);
    fail_resize = false;
    assert(feed_reserve_page(&feed) == FEED_PAGE_OK);
    assert(!feed.size && feed.cap && !feed_find_page(&feed, 7));
    // Reserved capacity makes installation independent of a later allocation failure.
    fail_resize = true;
    assert(feed_store_page(&feed, &staging) == FEED_PAGE_OK);
    fail_resize = false;
    assert(!staging.posts && !staging.size && !staging.cap);
    assert(feed_find_page(&feed, 7)->posts == original.posts);

    // Out-of-order pages can grow the vector without changing existing post storage or navigation.
    const uint64_t numbers[] = {12, 3, 8, 2};
    for (size_t i = 0; i < sizeof(numbers) / sizeof(numbers[0]); i++) {
        assert(feed_page_init(&staging, numbers[i]) == FEED_PAGE_OK);
        if (i == 3) {
            Feed before = feed;
            FeedPage pending = staging;
            fail_resize = true;
            assert(feed_store_page(&feed, &staging) == FEED_PAGE_ERR);
            assert(memcmp(&feed, &before, sizeof(feed)) == 0);
            assert(memcmp(&staging, &pending, sizeof(staging)) == 0);
            fail_resize = false;
        }
        assert(feed_store_page(&feed, &staging) == FEED_PAGE_OK);
    }
    assert(feed.size == 5 && feed.current_page_number == 7);
    assert(feed_find_page(&feed, 7)->posts == original.posts);
    assert(feed_find_page(&feed, 3)->page_number == 3);
    assert(!feed_find_page(&feed, 99));

    // Refreshing an existing page moves the new posts without growing the vector.
    assert(feed_page_init(&staging, 7) == FEED_PAGE_OK);
    post[0] = 0xaa;
    assert(feed_page_append_posts(&staging, post, sizeof(post)) == FEED_PAGE_OK);
    uint8_t* replacement = staging.posts;
    assert(feed_store_page(&feed, &staging) == FEED_PAGE_OK);
    assert(feed.size == 5 && !staging.posts);
    assert(feed_find_page(&feed, 7)->posts == replacement);
    assert(memcmp(replacement, post, sizeof(post)) == 0);
    feed_page_destroy(&staging);
    feed_destroy(&feed);
    assert(!feed.pages && !feed.size && !feed.cap);
    return 0;
}
