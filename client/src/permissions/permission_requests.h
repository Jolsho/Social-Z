/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#pragma once

#include "networking/networker.h"
#include "sz_common/requests/requests.h"

typedef void (*PermissionUpdateCallback)(
    struct Client* cli, ContextID id, int result, void* context
);

// Register or revoke hashes owned by the logged-in account; kind selects the signed operation.
// The batch must be nonempty and fit one networking pool buffer; split larger lists at the caller.
// Hashes are copied before return. Polling submits the request through the existing host hooks.
// ready runs once with CLIENT_PARSE_DONE only for APPLIED; all other outcomes report CLIENT_ERR.
// Immediate errors queue no callback. No contact state is changed; wait for success before sharing grants.
int permissions_update(
    struct Client* cli, RequestKind kind, const HashT* hashes, uint32_t count,
    PermissionUpdateCallback ready, void* context, ContextID* id
);

int permissions_send(struct Client* cli, ContextID id);
int permissions_handle_response(
    struct Client* cli, ContextID id, uint8_t* bytes, uint64_t size, uint64_t* consumed
);
CleanupResult permissions_cleanup(struct Client* cli, ContextID id);
