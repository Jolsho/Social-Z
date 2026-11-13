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
#include "blob/encrypted_blob_load.h"
#include "contacts/contacts.h"
#include "contacts/pending_contacts.h"
#include "feed/feed_directory.h"

typedef enum LoginPhase {
    LOGIN_ACCOUNT,
    LOGIN_DIRECTORY,
    LOGIN_CONTACTS,
    LOGIN_PENDING_CONTACTS,
} LoginPhase;

typedef struct LoginOperation {
    uint8_t response[ACCOUNT_RESPONSE_SIZE];
    size_t response_size;
    char username[ACCOUNT_USERNAME_MAX + 1];
    Buffer password;
    AccountResponseMetadata metadata;

    // Keep account state provisional until feeds, contacts, and pending permissions validate.
    LoginPhase phase;
    AccountHeader account;
    KeyPair keys;
    uint8_t key_envelope[ACCOUNT_KEY_ENVELOPE_SIZE];
    EncryptedBlobLoad page_blob;
    BlobStream page_stream;
    Buffer plaintext; // Reused between pages; never borrows host response bytes.
    bool plaintext_pooled;
    FeedDirectory directory;
    ContactList contacts;
    PendingContacts pending_contacts;
    uint64_t contact_page;
} LoginOperation;

// One context loads the account, directory, contact-page range, then pending permissions.
// Credentials and lists stay provisional until all responses validate.
int login_handle_response(
    struct Client* cli, ContextID id, uint8_t* bytes,
    uint64_t size, uint64_t* consumed
);
CleanupResult login_cleanup(struct Client* cli, ContextID id);
int login_send_next_page(struct Client* cli, ContextID id);
