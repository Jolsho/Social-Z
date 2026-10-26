/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#pragma once

#include "feed/feed_page.h"
#include "feed/feed_directory.h"
#include "feed/recipient_page.h"

struct Client;

typedef struct Feed {
    // Stable identity within the owner's namespace; independent of page numbers.
    HashT id;

    // Owned loaded pages; page numbers need not match their positions in this vector.
    FeedPage* pages;
    size_t size;
    size_t cap;
    uint64_t current_page_number;
    RecipientList recipients;
} Feed;

typedef struct FeedCollection {
    // Install metadata and items together through feed_collection_load, not an in-place directory GET.
    FeedDirectory directory;
    Feed* items; // One loaded-page container per directory entry, at the same index.
    size_t cap; // Shared capacity of items and directory.entries.
} FeedCollection;

// Move a parsed directory into an empty-page collection; failure leaves both unchanged.
// directory must be owned staging storage outside the collection.
// Replacing a collection invalidates Feed pointers, so no operations may borrow them.
int feed_collection_load(FeedCollection* feeds, FeedDirectory* directory);
// Reserve one new entry without changing membership; borrowed Feed pointers may move.
int feed_collection_reserve(FeedCollection* feeds);
Feed* feed_collection_find(FeedCollection* feeds, const HashT* id);
void feed_collection_destroy(FeedCollection* feeds);

// A zero-initialized Feed is empty; destruction also releases every loaded page.
void feed_destroy(Feed* feed);

// Find an already loaded page; NULL means it has not been loaded.
// The returned view can move when another page grows the vector.
FeedPage* feed_find_page(Feed* feed, uint64_t page_number);

// Reserve room for one additional page without installing it or changing navigation.
int feed_reserve_page(Feed* feed);

// Move a parsed page into the feed, replacing the same page number if already loaded.
// page must be owned staging storage outside this feed's vector.
// Success empties staging; allocation failure leaves both staging and feed unchanged.
int feed_store_page(Feed* feed, FeedPage* page);

// TODO: Define navigation and pending-load results before implementing these functions.
// Missing pages may initiate a request or queue work through the client.
// Returned page views will be borrowed and may move when the vector grows.
FeedPage* feed_get_current_page(struct Client* client, Feed* feed);
int feed_next_page(struct Client* client, Feed* feed);
