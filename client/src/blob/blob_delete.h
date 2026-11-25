/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#pragma once

#include "networking/networker.h"
#include "sz_common/codec.h"

typedef void (*BlobDeleteCallback)(struct Client* cli, ContextID id, int result, void* context);

// Queue a signed DELETE in the logged-in account's namespace. The label is copied before return.
// After a successful queue, ready runs once with CLIENT_PARSE_DONE on confirmation or CLIENT_ERR
// on failure or cancellation. Cancel with client_cancel_request(). The same label can be retried.
int blob_delete(
    struct Client* cli, const HashT* label, BlobDeleteCallback ready, void* context, ContextID* id
);

int blob_delete_handle_response(
    struct Client* cli, ContextID id, uint8_t* bytes, uint64_t size, uint64_t* consumed
);
CleanupResult blob_delete_cleanup(struct Client* cli, ContextID id);
