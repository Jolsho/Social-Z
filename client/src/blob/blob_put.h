/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#pragma once

#include "networking/networker.h"
#include "sz_client/client.h"
#include "sz_common/codec.h"
#include "sz_client/storage.h"
#include "sz_common/requests/requests.h"

// Runs once after upload resources are released and a borrowed file is restored.
// result is CLIENT_PARSE_DONE for a storage acknowledgement, CLIENT_ERR otherwise.
// Host-held send copies may still be outstanding; the callback may queue another upload.
// The closing context ID remains reserved until the callback returns.
typedef void (*BlobPutCallback)(
    struct Client* cli, ContextID id, int result, void* context
);

// Queue a signed insertion under the logged-in owner's label; client_poll advances it.
// Borrow ciphertext until completion, failure, or cancellation; keep its bytes unchanged.
// The caller supplies its complete hash. Only pooled copies are handed to the host.
// CLIENT_OK means queued. A STORED reply yields CLIENT_PARSE_DONE; rejection yields CLIENT_ERR.
int blob_put(
    struct Client* cli, const HashT* label,
    const uint8_t* ciphertext, size_t size, const HashT* hash, ContextID* id
);

// Queue already-encrypted pooled storage and move ownership into the uploader.
// Success clears the descriptor; failure leaves ownership with the caller.
// The buffer must come from the client pool; hash covers all ciphertext bytes.
int blob_put_buffer(
    struct Client* cli, const HashT* label, Buffer* buffer,
    const HashT* hash, ContextID* id
);

// Encrypt a nonempty plaintext blob of at most one crypto chunk, then queue its PUT.
// buffer is pooled and has room for encrypted_blob_size(buffer->size).
// Success moves ownership into the uploader and clears the caller's descriptor.
// Failure leaves ownership with the caller; bytes may have changed and must be wiped.
// As with blob_put, response parsing reports the eventual storage result.
int blob_put_plaintext(
    struct Client* cli, const HashT* label, Buffer* buffer,
    const Key* key, ContextID* id
);

// Prepare one small plaintext blob in place, retaining caller ownership for later PUT/retry.
// Same size/capacity requirements as blob_put_plaintext; return CLIENT_OK or CLIENT_ERR.
int blob_encrypt_in_place(Buffer* buffer, const Key* key, HashT* hash);

// Upload a readable ciphertext file through the same request/response protocol.
// Borrow its idle session exclusively until networking completes or cancellation drains its read.
// Restore its callback and leave it open for caller-managed close or retry.
// Reads use the networking send buffer; no complete ciphertext allocation or extra copy is needed.
int blob_put_file(
    struct Client* cli, const HashT* label, StorageID file,
    const HashT* hash, ContextID* id
);

// Attach completion to a live upload. Call after queuing, before polling or response delivery.
// context stays alive until the callback, including cancellation and transport failure.
void blob_put_on_complete(
    struct Client* cli, ContextID id, BlobPutCallback ready, void* context
);

int blob_put_send_next(struct Client* cli, ContextID id);

// Shared byte-sending step; the operation owns all progress and installs its file callback.
// file selects a borrowed ciphertext file; otherwise ciphertext supplies the source bytes.
// Called only with client ownership of the send buffer; no operation allocation or callback setup.
// May submit a file read or call request_end(), which can synchronously finish the operation.
int blob_upload_write_next(
    struct Client* cli, ContextID id, const Request* request,
    const uint8_t* ciphertext, StorageID file, size_t* offset, bool* read_ready
);
int blob_put_handle_response(
    struct Client* cli, ContextID id, uint8_t* bytes,
    uint64_t size, uint64_t* consumed
);
CleanupResult blob_put_cleanup(struct Client* cli, ContextID id);
