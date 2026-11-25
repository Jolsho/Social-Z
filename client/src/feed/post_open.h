/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#pragma once

#include "feed/feed_page.h"
#include "package/package_file.h"

typedef void (*PostOpenCallback)(
    struct Client* cli, StorageID file, StorageResult result, void* context
);

typedef struct PostOpen {
    ContextID request; // Package lookup first, then a page PUT on a confirmed node miss.
    HashT feed_id, label;
    uint64_t page_number, post_number;
    FeedPage draft;
    PostOpenCallback ready;
    void* context;
} PostOpen;

// Open a post from an already loaded page. Start with zeroed operation and destination objects.
// Keep both alive and serialize changes to the page until ready. Cancel using operation->request.
// STORAGE_OK transfers a pinned package reader. STORAGE_NOT_FOUND means the entry is gone.
// A failed cleanup save reports STORAGE_ERROR and keeps the live entry for retry.
// The callback's ID is zero if there is no file to close. After a rejected local close,
// install a new file callback on the returned session before closing it again.
int post_open(
    struct Client* cli, PostOpen* operation, const HashT* feed_id,
    uint64_t page_number, uint64_t post_number, PackageFile* destination,
    PostOpenCallback ready, void* context
);
