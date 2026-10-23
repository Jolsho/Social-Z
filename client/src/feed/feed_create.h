/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#pragma once

#include "feed/feed.h"
#include "networking/networker.h"
#include "sz_common/requests/requests.h"

typedef enum FeedCreatePhase {
    FEED_CREATE_EMPTY,
    FEED_CREATE_DIRECTORY,
    FEED_CREATE_PAGE,
    FEED_CREATE_DONE,
} FeedCreatePhase;

struct FeedCreation;
typedef void (*FeedCreateCallback)(
    struct Client* cli, struct FeedCreation* creation, int result, void* context
);

typedef struct FeedCreation {
    FeedCreatePhase phase;
    ContextID request;
    FeedDirectoryEntry entry; // Generated once; retries keep its feed ID.
    Feed feed; // Owned staging, moved into the collection after both uploads succeed.
    size_t index;
    Buffer page_ciphertext, directory_ciphertext;
    HashT page_hash, directory_hash;
    Request upload;
    size_t upload_offset;
    int result;
    FeedCreateCallback ready;
    void* context;
} FeedCreation;

// Start with zeroed state; keep its address stable until an attempt's callback finishes.
// Upload the directory reference followed by page 0, then install the feed locally.
// Failure/cancellation leaves live membership unchanged and retains staging for retry.
// Serialize collection/directory changes and operations borrowing its Feed pointers through retries.
// SELECTED starts with no recipients; recipient-list population is separate work.
// CLIENT_OK queues work; callback reports CLIENT_PARSE_DONE or CLIENT_ERR.
int feed_create(
    struct Client* cli, FeedCreation* creation, FeedAudience audience,
    FeedCreateCallback ready, void* context
);
int feed_create_retry(struct Client* cli, FeedCreation* creation);
int feed_create_cancel(struct Client* cli, FeedCreation* creation);
// Only when no attempt is active. Failure/cancellation may already have stored remote data.
void feed_create_destroy(struct Client* cli, FeedCreation* creation);

int feed_create_send_next(struct Client* cli, ContextID id);
int feed_create_handle_response(
    struct Client* cli, ContextID id, uint8_t* bytes,
    uint64_t size, uint64_t* consumed
);
CleanupResult feed_create_cleanup(struct Client* cli, ContextID id);
