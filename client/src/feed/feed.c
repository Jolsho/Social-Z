/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "feed/feed.h"
#include <stdlib.h>

void feed_collection_destroy(FeedCollection* feeds) {
    for (size_t i = 0; i < feeds->directory.size; i++) {
        feed_destroy(&feeds->items[i]);
    }
    free(feeds->items);
    feed_directory_destroy(&feeds->directory);
    *feeds = (FeedCollection){0};
}

int feed_collection_load(FeedCollection* feeds, FeedDirectory* directory) {
    Feed* items = NULL;
    if (directory->size) {
        items = calloc(directory->size, sizeof(*items));
        if (!items) {
            return FEED_DIRECTORY_ERR;
        }
    }

    for (size_t i = 0; i < directory->size; i++) {
        items[i].id = directory->entries[i].id;
        items[i].current_page_number = directory->entries[i].current_page_number;
    }

    // Loaded pages are deliberately empty; navigation fetches them separately.
    feed_collection_destroy(feeds);
    feeds->directory = *directory;
    feeds->items = items;
    feeds->cap = directory->size;
    *directory = (FeedDirectory){0};
    return FEED_DIRECTORY_OK;
}

int feed_collection_reserve(FeedCollection* feeds) {
    if (feeds->directory.size < feeds->cap) {
        return FEED_DIRECTORY_OK;
    }
    if (feeds->cap > SIZE_MAX / 2) {
        return FEED_DIRECTORY_ERR;
    }

    size_t capacity = feeds->cap ? feeds->cap * 2 : 4;
    Feed* items = calloc(capacity, sizeof(*items));
    FeedDirectoryEntry* entries = calloc(capacity, sizeof(*entries));
    if (!items || !entries) {
        free(items);
        free(entries);
        return FEED_DIRECTORY_ERR;
    }

    size_t count = feeds->directory.size;
    if (count) {
        memcpy(items, feeds->items, count * sizeof(*items));
        memcpy(entries, feeds->directory.entries, count * sizeof(*entries));
    }
    // Move the containers, preserving ownership of every existing page allocation.
    free(feeds->items);
    free(feeds->directory.entries);
    feeds->items = items;
    feeds->directory.entries = entries;
    feeds->cap = capacity;
    return FEED_DIRECTORY_OK;
}

Feed* feed_collection_find(FeedCollection* feeds, const HashT* id) {
    for (size_t i = 0; i < feeds->directory.size; i++) {
        if (memcmp(feeds->items[i].id.b, id->b, HASH_SIZE) == 0) {
            return &feeds->items[i];
        }
    }
    return NULL;
}

FeedPage* feed_find_page(Feed* feed, uint64_t page_number) {
    // Pages may arrive out of order, so their vector positions are not page numbers.
    for (size_t i = 0; i < feed->size; i++) {
        if (feed->pages[i].page_number == page_number) {
            return &feed->pages[i];
        }
    }
    return NULL;
}

int feed_reserve_page(Feed* feed) {
    if (feed->size < feed->cap) {
        return FEED_PAGE_OK;
    }
    if (feed->cap > SIZE_MAX / sizeof(FeedPage) / 2) {
        return FEED_PAGE_ERR;
    }
    size_t capacity = feed->cap ? feed->cap * 2 : 4;
    FeedPage* pages = realloc(feed->pages, capacity * sizeof(*pages));
    if (!pages) {
        return FEED_PAGE_ERR;
    }
    feed->pages = pages;
    feed->cap = capacity;
    return FEED_PAGE_OK;
}

int feed_store_page(Feed* feed, FeedPage* page) {
    FeedPage* loaded = feed_find_page(feed, page->page_number);
    if (loaded) {
        // A refreshed page replaces the previous owned posts, including their package keys.
        feed_page_destroy(loaded);
    } else {
        if (feed_reserve_page(feed) != FEED_PAGE_OK) {
            return FEED_PAGE_ERR;
        }
        loaded = &feed->pages[feed->size++];
    }

    // Transfer ownership only after storage is available; cleanup can now discard empty staging.
    *loaded = *page;
    *page = (FeedPage){0};
    return FEED_PAGE_OK;
}

void feed_destroy(Feed* feed) {
    if (!feed) {
        return;
    }

    for (size_t i = 0; i < feed->size; i++) {
        feed_page_destroy(&feed->pages[i]);
    }
    free(feed->pages);
    recipient_list_destroy(&feed->recipients);
    memset(feed, 0, sizeof(*feed));
}
