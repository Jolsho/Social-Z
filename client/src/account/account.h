/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#pragma once

#include "sz_common/requests/requests.h"

#ifdef __cplusplus
extern "C" {
#endif

#define ACCOUNT_HEADER_SIZE 100
#define LOGIN_PASSWORD_MAX 1024
#define ACCOUNT_KEY_ENVELOPE_SIZE 113
#define ENCRYPTED_ACCOUNT_HEADER_SIZE 254

typedef struct AccountHeader {
    uint64_t first_feed_page;
    uint64_t current_feed_page;

    uint64_t first_recipient_page;
    uint64_t current_recipient_page;

    HashT inbox_head_locator;

    Key signing_seed;
    Key data_key; // Recovered from the password envelope; omitted from the header plaintext.
} AccountHeader;

/* V1, kind 2 plaintext. Integers are big-endian; first pages cannot exceed current pages.
 * data_key encrypts this header and private data; the password wraps only data_key.
 * Return 0 or -1. Failed calls leave outputs unchanged.
 */
int marshal_account_header(
    uint8_t* out,
    size_t capacity,
    size_t* size,
    const AccountHeader* header
);

int parse_account_header(
    AccountHeader* out,
    const uint8_t* bytes,
    size_t size
);

// Preserve a previously authenticated key envelope and encrypt updated fields with data_key.
// No password is needed. Keep the envelope and data_key from the same login.
// Output may overlap the envelope; failure leaves output unchanged.
int rewrite_account_header(
    uint8_t out[ENCRYPTED_ACCOUNT_HEADER_SIZE], const char* username,
    const uint8_t envelope[ACCOUNT_KEY_ENVELOPE_SIZE], const AccountHeader* header
);

/* Passwords stay local. Fresh salt and stream headers on every encryption.
 * Decryption binds the recovered signing identity to the username lookup's account key.
 * Borrowed inputs are not retained. Return 0 or -1; failed calls leave outputs unchanged.
 */
int encrypt_account_header(
    uint8_t out[ENCRYPTED_ACCOUNT_HEADER_SIZE],
    const char* username,
    const uint8_t* password,
    size_t password_size,
    const AccountHeader* header
);

int decrypt_account_header(
    AccountHeader* header,
    KeyPair* keys,
    const Key* account,
    const char* username,
    const uint8_t* password,
    size_t password_size,
    const uint8_t* blob,
    size_t blob_size
);

#ifdef __cplusplus
}
#endif
