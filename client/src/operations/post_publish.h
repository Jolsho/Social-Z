/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#pragma once

#include "content/feed_page.h"
#include "filesystem/filesystem.h"

#define POST_PUBLISH_FULL -5 // Rollover needs an account-header update; not handled here.

typedef enum PostPublishPhase {
    POST_PUBLISH_EMPTY,
    POST_PUBLISH_PACKAGE,
    POST_PUBLISH_FEED,
    POST_PUBLISH_DONE,
} PostPublishPhase;

struct PostPublication;
typedef void (*PostPublishCallback)(
    struct Client* cli, struct PostPublication* publication, int result, void* context
);

typedef struct PostPublication {
    PostPublishPhase phase; // Retry resumes the first unacknowledged write.
    ContextID request; // Nonzero until upload completion, including pending file-read cleanup.
    StorageID file; // Borrowed prepared ciphertext; caller closes it after publication/retry.
    HashT package_hash, feed_label, feed_hash;
    FeedPage page; // Provisional posts; moves into the live feed only after acknowledgement.
    Buffer ciphertext; // Encrypted page retained unchanged across failed attempts.
    PostPublishCallback ready;
    void* context;
} PostPublication;

// Append one post to the logged-in user's currently loaded account feed page.
// Start with a zeroed publication and keep its address stable until destroyed.
// The prepared file's hash and account identity must match the post metadata.
// Caller serializes edits/reloads of the target page through completion and retries.
// Do not close or modify the prepared file while this publication may still need it.
// CLIENT_OK queues work; ready reports CLIENT_PARSE_DONE or CLIENT_ERR for that attempt.
// An immediate error queues nothing and leaves publication empty; FULL requires rollover.
int post_publish(
    struct Client* cli, PostPublication* publication, StorageID prepared,
    const uint8_t post[POST_SIZE], const HashT* feed_label,
    PostPublishCallback ready, void* context
);

// Retry an inactive failed publication, preserving its labels, hashes, and ciphertext bytes.
// Success/cancellation may already have stored a blob; failure never deletes remote data.
int post_publish_retry(struct Client* cli, PostPublication* publication);
int post_publish_cancel(struct Client* cli, PostPublication* publication);

// Only after an attempt's callback (or immediate start failure); never during pending cleanup.
// Wipes provisional posts and returns the page ciphertext buffer. Leaves the caller's file open.
void post_publish_destroy(struct Client* cli, PostPublication* publication);
