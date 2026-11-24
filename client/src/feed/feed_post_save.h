/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#pragma once

#include "feed/feed_page.h"
#include "blob/encrypted_blob_load.h"
#include "networking/networker.h"
#include "sz_common/requests/requests.h"

typedef enum FeedPostPhase {
    FEED_POST_EMPTY,
    FEED_POST_PREPARE,
    FEED_POST_LOAD,
    FEED_POST_CHECKPOINT,
    FEED_POST_DIRECTORY,
    FEED_POST_PAGE,
    FEED_POST_DONE,
} FeedPostPhase;

struct FeedPostSave;
typedef void (*FeedPostCallback)(
    struct Client* cli, struct FeedPostSave* save, int result, void* context
);
// Build the optional encrypted write that must reach storage before the feed changes.
typedef int (*FeedPostCheckpoint)(struct Client* cli, struct FeedPostSave* save);

typedef struct FeedPostSave {
    FeedPostPhase phase;
    ContextID request; // One network context for the load and all writes in an attempt.
    size_t feed_index;
    uint64_t page_number;
    uint8_t post[POST_SIZE]; // Owned input for the single-post entry point.
    const uint8_t* post_view;
    const uint8_t* const* posts;
    size_t post_count;
    size_t saved_count; // Input prefix confirmed on success, including duplicates.
    bool duplicate; // On success, the entire confirmed prefix was already stored.
    size_t previous_duplicates; // Input prefix that already exists on the page before a rollover.

    EncryptedBlobLoad load; // Decoder state only, not a separate networking operation.
    FeedPage page; // Owned staging; never expose an unacknowledged append in the live feed.
    Buffer ciphertext; // Plaintext during LOAD, then encrypted page bytes retained for retry.
    Buffer directory_ciphertext;
    Buffer checkpoint_ciphertext;
    HashT checkpoint_label, checkpoint_hash;
    FeedPostCheckpoint checkpoint;
    HashT page_hash, directory_hash;
    Request upload;
    size_t upload_offset;
    uint8_t reply[BLOB_PUT_RESPONSE_SIZE];
    size_t reply_size;
    int result;
    FeedPostCallback ready;
    void* context;
} FeedPostSave;

// Save an already verified post, such as voucher_prepare_post's output. No package transfer occurs.
// Start zeroed and keep save stable until destroyed. Collection/directory/feed edits stay serialized
// through attempts and retries; loaded page pointers may move when reserving capacity.
// Fetch the current page if absent. Deduplicate by package label on that page only.
// A duplicate succeeds without a PUT; a match on an older page does not prevent a new append.
// Otherwise save optional directory rollover first, then the changed page; install only after OK.
// CLIENT_OK queues work; ready reports DONE, ERR, or NOT_FOUND/PENDING for a terminal current-page lookup.
// Failure/cancellation preserves live posts and retains staging for retry. Immediate errors queue no callback.
int feed_post_save(
    struct Client* cli, FeedPostSave* save, const HashT* feed_id, const uint8_t post[POST_SIZE],
    FeedPostCallback ready, void* context
);
// Save one page's worth of an ordered batch for the same feed. A full current page can roll over.
// The remaining suffix is for a subsequent save. Keep the input views and bytes valid across retries.
// The callback reports saved_count only on success. A save with only duplicates skips the PUT.
int feed_post_save_batch(
    struct Client* cli, FeedPostSave* save, const HashT* feed_id,
    const uint8_t* const* posts, size_t count, FeedPostCheckpoint checkpoint,
    FeedPostCallback ready, void* context
);
int feed_post_save_retry(struct Client* cli, FeedPostSave* save);
int feed_post_save_cancel(struct Client* cli, FeedPostSave* save);
// Only after an attempt's callback or an immediate start failure. Wipe retained posts and pooled bytes.
void feed_post_save_destroy(struct Client* cli, FeedPostSave* save);

int feed_post_send_next(struct Client* cli, ContextID id);
int feed_post_handle_response(
    struct Client* cli, ContextID id, uint8_t* bytes, uint64_t size, uint64_t* consumed
);
CleanupResult feed_post_cleanup(struct Client* cli, ContextID id);
