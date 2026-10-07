/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#pragma once

#include "sz_client/client.h"
#include "sz_common/codec.h"

// Queue a signed insertion under the logged-in owner's label; client_poll advances it.
// Borrow ciphertext until completion, failure, or cancellation; keep its bytes unchanged.
// The caller supplies its complete hash. Only pooled copies are handed to the host.
// CLIENT_OK means queued. A STORED reply yields CLIENT_PARSE_DONE; rejection yields CLIENT_ERR.
int blob_put(
    struct Client* cli, const HashT* label,
    const uint8_t* ciphertext, size_t size, const HashT* hash, ContextID* id
);

int blob_put_send_next(struct Client* cli, ContextID id);
int blob_put_handle_response(
    struct Client* cli, ContextID id, uint8_t* bytes, uint64_t size
);
void blob_put_cleanup(struct Client* cli, ContextID id);
