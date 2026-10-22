/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#pragma once

#include "networking/networker.h"
#include "account/account.h"
#include "sz_client/client.h"
#include "sz_common/requests/requests.h"
#include "memory/buffers.h"
#include "blob/blob_transfer.h"
#include "blob/encrypted_blob_load.h"

typedef struct LoginOperation {
    BlobTransfer blob;
    bool metadata_ready;
    char username[ACCOUNT_USERNAME_MAX + 1];
    Buffer password;
    AccountResponseMetadata metadata;

    // Account credentials stay provisional until the directory has also been verified.
    bool account_ready;
    AccountHeader account;
    KeyPair keys;
    uint8_t key_envelope[ACCOUNT_KEY_ENVELOPE_SIZE];
    EncryptedBlobLoad directory_blob;
    Buffer directory_plaintext;
} LoginOperation;

// One context handles account metadata/header, then a polled directory GET.
// Credentials stay provisional until both responses validate; cleanup wipes them on failure.
int login_handle_response(
    struct Client* cli, ContextID id, uint8_t* bytes,
    uint64_t size, uint64_t* consumed
);
CleanupResult login_cleanup(struct Client* cli, ContextID id);
int login_send_directory(struct Client* cli, ContextID id);
