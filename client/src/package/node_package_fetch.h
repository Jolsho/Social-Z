/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#pragma once

#include "networking/networker.h"
#include "sz_common/requests/package_fetch.h"

struct NodePackageFetch;
typedef void (*NodePackageItemCallback)(
    struct Client* cli, struct NodePackageFetch* fetch, uint32_t index,
    PackageFetchItemStatus status, void* context
);
typedef void (*NodePackageFetchCallback)(
    struct Client* cli, struct NodePackageFetch* fetch, int result, void* context
);

typedef struct NodePackageFetch {
    ContextID request;
    Buffer batch; // Owned pooled signed snapshot; the host receives a separate send copy.
    uint32_t count, pending;
    PackageFetchResponse response; // Initial results plus applied completions, retained after callback.
    uint8_t frame[PACKAGE_FETCH_INITIAL_MAX_SIZE]; // One initial frame or four-byte completion at a time.
    size_t frame_size;
    bool initial_received; // response is valid only after this flag; receive progress resets on retry.
    bool in_item_callback; // Defer cancellation cleanup until this borrowed callback returns.
    int result;
    NodePackageItemCallback on_item;
    NodePackageFetchCallback ready;
    void* context;
} NodePackageFetch;

// After feed saves succeed, ask our node to store packages referenced by 1..64 hash_voucher() values.
// This does not download package bytes into the client, change feeds, or iterate the voucher inbox.
// Start zeroed and keep fetch stable through attempts/retries. Inputs are copied before returning.
// CLIENT_OK queues work; immediate errors queue no callbacks and leave fetch empty.
// on_item is optional: report each initial status in request order, then pending completions as they arrive.
// Indices refer to the original hash order, including repeats; initial PENDING is not a terminal outcome.
// Item callbacks may queue other work or cancel this request. Destroy/retry only after ready.
// Cancel through client_cancel_request(cli, fetch->request); accepted node jobs remain independent.
// ready runs once per attempt after cleanup. DONE means the stream completed, including DENIED/FAILED
// items; inspect response.items for individual outcomes. A whole-batch denial reports CLIENT_DENIED.
// ERR reports transport, framing, cancellation, or pool failure; last accepted progress remains readable.
// The host must call client_request_failed if the response ends while any frame/item is incomplete.
int node_packages_fetch(
    struct Client* cli, NodePackageFetch* fetch, const HashT* voucher_hashes, uint32_t count,
    NodePackageItemCallback on_item, NodePackageFetchCallback ready, void* context
);

// Retry an inactive attempt with retained signed bytes; reset progress and resend the whole batch.
// Item callbacks may repeat across attempts. The node reuses stored copies/jobs without another transfer.
// A fully stored batch releases its snapshot; otherwise retain it for explicit retry or destruction.
int node_packages_fetch_retry(struct Client* cli, NodePackageFetch* fetch);
void node_packages_fetch_destroy(struct Client* cli, NodePackageFetch* fetch);

int node_packages_fetch_send(struct Client* cli, ContextID id);
int node_packages_fetch_handle_response(
    struct Client* cli, ContextID id, uint8_t* bytes, uint64_t size, uint64_t* consumed
);
CleanupResult node_packages_fetch_cleanup(struct Client* cli, ContextID id);
