/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#pragma once

#include "feed/feed_page.h"
#include "filesystem/filesystem.h"
#include "networking/networker.h"
#include "sz_common/requests/requests.h"

typedef enum PostPublishPhase {
    POST_PUBLISH_EMPTY,
    POST_PUBLISH_PACKAGE,
    POST_PUBLISH_FEED,
    POST_PUBLISH_ACCOUNT,
    POST_PUBLISH_DONE,
} PostPublishPhase;

struct PostPublication;
typedef void (*PostPublishCallback)(
    struct Client* cli, struct PostPublication* publication, int result, void* context
);

typedef struct PostPublication {
    PostPublishPhase phase; // Retry resumes the first unacknowledged write.
    ContextID request; // One context per attempt, retained across all upload phases.
    StorageID file; // Borrowed prepared ciphertext; caller closes it after publication/retry.
    HashT package_hash, feed_hash;
    HashT feed_label; // Snapshot the destination label so retries address the same slot.
    FeedPage page; // Provisional posts; moves into the live feed only after acknowledgement.
    Buffer ciphertext; // Encrypted page retained unchanged across failed attempts.
    Buffer account_ciphertext; // Empty without rollover; exact header bytes retained for retry.
    HashT account_hash;

    Request upload; // Signed PUT for the current phase; no separate uploader object.
    size_t upload_offset;
    bool read_ready; // The pending file read filled this context's networking send buffer.
    FileReadyCallback file_ready; // Restore the borrowed file after its package upload.
    void* file_context;
    int result; // Failure unless every required upload has been acknowledged.

    PostPublishCallback ready;
    void* context;
} PostPublication;

// Append one post to the logged-in user's currently loaded account feed page.
// Start with a zeroed publication and keep its address stable until destroyed.
// The network context points directly here; sender, response parser, and cleanup share this state.
// The prepared file's hash and account identity must match the post metadata.
// Caller serializes feed changes and account updates through completion and retries.
// A full page starts the next numbered page; UINT64_MAX cannot advance.
// Do not close or modify the prepared file while this publication may still need it.
// CLIENT_OK queues work; ready reports CLIENT_PARSE_DONE or CLIENT_ERR for that attempt.
// An immediate error queues nothing and leaves publication empty.
int post_publish(
    struct Client* cli, PostPublication* publication, StorageID prepared,
    const uint8_t post[POST_SIZE],
    PostPublishCallback ready, void* context
);

// Retry an inactive failed publication, preserving its labels, hashes, and ciphertext bytes.
// Success/cancellation may already have stored a blob; failure never deletes remote data.
int post_publish_retry(struct Client* cli, PostPublication* publication);
int post_publish_cancel(struct Client* cli, PostPublication* publication);

// Only after an attempt's callback (or immediate start failure); never during pending cleanup.
// Wipes staging and returns ciphertext buffers. Leaves the caller's file open.
void post_publish_destroy(struct Client* cli, PostPublication* publication);

int post_publish_send_next(struct Client* cli, ContextID id);
int post_publish_handle_response(
    struct Client* cli, ContextID id, uint8_t* bytes,
    uint64_t size, uint64_t* consumed
);
CleanupResult post_publish_cleanup(struct Client* cli, ContextID id);
