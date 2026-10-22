/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "account/account.h"
#include "crypto/crypto.h"
#include <stdbool.h>
#include <sodium.h>

// The password envelope wraps only data_key. A separate stream encrypts the header.
enum {
    PASSWORD_HEADER_SIZE = 64, // KDF profile:20, salt:16, stream header:24, length:4
    KEY_CIPHER_SIZE = KEY_SIZE + CRYPT_RECORD_OVERHEAD,
    ACCOUNT_CIPHER_SIZE = ACCOUNT_HEADER_SIZE + CRYPT_RECORD_OVERHEAD,
};
_Static_assert(
    ACCOUNT_KEY_ENVELOPE_SIZE == PASSWORD_HEADER_SIZE + KEY_CIPHER_SIZE,
    "Account key envelope size"
);
_Static_assert(
    ENCRYPTED_ACCOUNT_HEADER_SIZE == ACCOUNT_KEY_ENVELOPE_SIZE +
        CRYPT_HEADER_SIZE + ACCOUNT_CIPHER_SIZE,
    "Account blob size"
);
_Static_assert(crypto_pwhash_SALTBYTES == 16, "Account salt size");

static uint64_t read_uint(const uint8_t* p, size_t n) {
    uint64_t v = 0;

    for (size_t i = 0; i < n; i++) {
        v = (v << 8) | p[i];
    }

    return v;
}

static void write_uint(
    uint8_t* p,
    uint64_t v,
    size_t n
) {
    while (n) {
        p[--n] = (uint8_t)v;
        v >>= 8;
    }
}

static size_t account_associated_data(
    uint8_t* out,
    const uint8_t* header,
    size_t header_size,
    const char* username
) {
    size_t n = account_username_size(username);
    memcpy(out, header, header_size);
    write_uint(out + header_size, n, 2);
    memcpy(out + header_size + 2, username, n);

    return header_size + 2 + n;
}

static int derive_password_key(
    uint8_t* key,
    const uint8_t* password,
    size_t n,
    const uint8_t* header
) {
    /* V1 accepts one bounded profile, independent of changing library defaults. */
    if (!password || !n || n > LOGIN_PASSWORD_MAX ||
        read_uint(header, 2) != 1 || read_uint(header + 2, 2) != 1 ||
        read_uint(header + 4, 4) != crypto_pwhash_ALG_ARGON2ID13 ||
        read_uint(header + 8, 4) != 2 || read_uint(header + 12, 8) != 64 * 1024 * 1024 ||
        read_uint(header + 60, 4) != KEY_CIPHER_SIZE) {
        return -1;
    }

    return crypto_pwhash(key, KEY_SIZE, (const char*)password, n, header + 20,
                        2, 64 * 1024 * 1024, crypto_pwhash_ALG_ARGON2ID13);
}

static bool valid_pages(const AccountHeader* header) {
    return header->first_feed_page <= header->current_feed_page &&
           header->first_recipient_page <= header->current_recipient_page;
}

int marshal_account_header(
    uint8_t* out,
    size_t capacity,
    size_t* size,
    const AccountHeader* header
) {
    if (!out || !size || !header || capacity < ACCOUNT_HEADER_SIZE) {
        return -1;
    }

    if (!valid_pages(header)) {
        return -1;
    }

    // Big-endian u16 fields: version 1, then record kind 2 (account header).
    out[0] = 0;
    out[1] = 1;
    out[2] = 0;
    out[3] = 2;

    write_uint(out + 4, header->first_feed_page, 8);
    write_uint(out + 12, header->current_feed_page, 8);

    write_uint(out + 20, header->first_recipient_page, 8);
    write_uint(out + 28, header->current_recipient_page, 8);

    memcpy(out + 36, header->inbox_head_locator.b, HASH_SIZE);

    memcpy(out + 68, header->signing_seed.b, KEY_SIZE);

    *size = ACCOUNT_HEADER_SIZE;
    return 0;
}

int parse_account_header(
    AccountHeader* out,
    const uint8_t* bytes,
    size_t size
) {
    if (!out || !bytes || size != ACCOUNT_HEADER_SIZE) {
        return -1;
    }

    if (bytes[0] != 0 || bytes[1] != 1 || bytes[2] != 0 || bytes[3] != 2) {
        return -1;
    }

    AccountHeader header = {0};

    header.first_feed_page = read_uint(bytes + 4, 8);
    header.current_feed_page = read_uint(bytes + 12, 8);

    header.first_recipient_page = read_uint(bytes + 20, 8);
    header.current_recipient_page = read_uint(bytes + 28, 8);

    memcpy(header.inbox_head_locator.b, bytes + 36, HASH_SIZE);

    if (!valid_pages(&header)) {
        return -1;
    }

    memcpy(header.signing_seed.b, bytes + 68, KEY_SIZE);

    *out = header;
    return 0;
}

int rewrite_account_header(
    uint8_t out[ENCRYPTED_ACCOUNT_HEADER_SIZE], const char* username,
    const uint8_t envelope[ACCOUNT_KEY_ENVELOPE_SIZE], const AccountHeader* header
) {
    if (!out || !envelope || !header || !account_username_size(username)) {
        return -1;
    }

    uint8_t blob[ENCRYPTED_ACCOUNT_HEADER_SIZE] = {0};
    uint8_t ad[CRYPT_HEADER_SIZE + 2 + ACCOUNT_USERNAME_MAX];
    CryptCtx crypto = {0};
    uint8_t* stream_header = blob + ACCOUNT_KEY_ENVELOPE_SIZE;
    Buffer record = {
        stream_header + CRYPT_HEADER_SIZE, ACCOUNT_CIPHER_SIZE, ACCOUNT_HEADER_SIZE
    };
    size_t size;
    int result = -1;

    // Staging supports in-place replacement without modifying output on failure.
    memcpy(blob, envelope, ACCOUNT_KEY_ENVELOPE_SIZE);
    if (marshal_account_header(record.b, record.cap, &size, header) == 0 &&
        crypt_init_encrypt(&crypto, stream_header, &header->data_key) == 0) {
        // Do not bind this stream to the password envelope: password changes can replace it alone.
        size_t ad_size = account_associated_data(ad, stream_header, CRYPT_HEADER_SIZE, username);
        if (encrypt(&crypto, &record, ad, ad_size, true) == 0) {
            memcpy(out, blob, sizeof(blob));
            result = 0;
        }
    }

    sodium_memzero(blob, sizeof(blob));
    crypt_clear(&crypto);
    return result;
}

int encrypt_account_header(
    uint8_t out[ENCRYPTED_ACCOUNT_HEADER_SIZE],
    const char* username,
    const uint8_t* password,
    size_t password_size,
    const AccountHeader* header
) {
    if (!out || !header || !account_username_size(username) ||
        !password || !password_size || password_size > LOGIN_PASSWORD_MAX || sodium_init() < 0) {
        return -1;
    }

    uint8_t envelope[ACCOUNT_KEY_ENVELOPE_SIZE] = {0};
    uint8_t ad[PASSWORD_HEADER_SIZE + 2 + ACCOUNT_USERNAME_MAX];
    Key password_key = {0};
    CryptCtx crypto = {0};
    int result = -1;

    write_uint(envelope, 1, 2); // Version and password-encryption suite.
    write_uint(envelope + 2, 1, 2);
    write_uint(envelope + 4, crypto_pwhash_ALG_ARGON2ID13, 4);
    write_uint(envelope + 8, 2, 4);
    write_uint(envelope + 12, 64 * 1024 * 1024, 8);
    randombytes_buf(envelope + 20, 16);
    write_uint(envelope + 60, KEY_CIPHER_SIZE, 4);
    memcpy(envelope + PASSWORD_HEADER_SIZE, header->data_key.b, KEY_SIZE);

    if (derive_password_key(password_key.b, password, password_size, envelope) == 0 &&
        crypt_init_encrypt(&crypto, envelope + 36, &password_key) == 0) {
        size_t ad_size = account_associated_data(ad, envelope, PASSWORD_HEADER_SIZE, username);
        Buffer record = {envelope + PASSWORD_HEADER_SIZE, KEY_CIPHER_SIZE, KEY_SIZE};
        if (encrypt(&crypto, &record, ad, ad_size, true) == 0) {
            result = rewrite_account_header(out, username, envelope, header);
        }
    }

    sodium_memzero(&password_key, sizeof(password_key));
    sodium_memzero(envelope, sizeof(envelope));
    crypt_clear(&crypto);
    return result;
}

int decrypt_account_header(
    AccountHeader* header,
    KeyPair* keys,
    const Key* account,
    const char* username,
    const uint8_t* password,
    size_t password_size,
    const uint8_t* blob,
    size_t blob_size
) {
    if (!header || !keys || !account || !blob || blob_size != ENCRYPTED_ACCOUNT_HEADER_SIZE ||
        !account_username_size(username) || sodium_init() < 0) {
        return -1;
    }

    Key password_key = {0}, data_key = {0}, converted;
    uint8_t key_record[KEY_CIPHER_SIZE], plain[ACCOUNT_CIPHER_SIZE];
    uint8_t ad[PASSWORD_HEADER_SIZE + 2 + ACCOUNT_USERNAME_MAX];
    KeyPair recovered = {0};
    AccountHeader parsed = {0};
    CryptCtx crypto = {0};
    int result = -1;

    // First unlock data_key. Both streams require a final authenticated record.
    memcpy(key_record, blob + PASSWORD_HEADER_SIZE, sizeof(key_record));
    Buffer record = {key_record, sizeof(key_record), sizeof(key_record)};
    size_t ad_size = account_associated_data(ad, blob, PASSWORD_HEADER_SIZE, username);
    if (derive_password_key(password_key.b, password, password_size, blob) != 0 ||
        crypt_init_decrypt(&crypto, blob + 36, &password_key) != 0 ||
        decrypt(&crypto, &record, ad, ad_size, true) != 0) {
        goto done;
    }
    memcpy(data_key.b, key_record, KEY_SIZE);

    // The mutable header depends on data_key and username, not the replaceable password envelope.
    const uint8_t* stream_header = blob + ACCOUNT_KEY_ENVELOPE_SIZE;
    memcpy(plain, stream_header + CRYPT_HEADER_SIZE, sizeof(plain));
    record = (Buffer){plain, sizeof(plain), sizeof(plain)};
    ad_size = account_associated_data(ad, stream_header, CRYPT_HEADER_SIZE, username);
    if (crypt_init_decrypt(&crypto, stream_header, &data_key) == 0 &&
        decrypt(&crypto, &record, ad, ad_size, true) == 0 &&
        parse_account_header(&parsed, plain, record.size) == 0 &&
        crypto_sign_seed_keypair(recovered.pub.b, recovered.priv.b, parsed.signing_seed.b) == 0 &&
        sodium_memcmp(recovered.pub.b, account->b, KEY_SIZE) == 0 &&
        crypto_sign_ed25519_pk_to_curve25519(converted.b, recovered.pub.b) == 0) {
        parsed.data_key = data_key;
        *keys = recovered;
        *header = parsed;
        result = 0;
    }

done:
    sodium_memzero(&password_key, sizeof(password_key));
    sodium_memzero(&data_key, sizeof(data_key));
    sodium_memzero(key_record, sizeof(key_record));
    sodium_memzero(plain, sizeof(plain));
    sodium_memzero(&recovered, sizeof(recovered));
    sodium_memzero(&parsed, sizeof(parsed));
    crypt_clear(&crypto);
    return result;
}
