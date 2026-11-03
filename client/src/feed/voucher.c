/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "feed/voucher.h"
#include "crypto/crypto.h"
#include "sz_common/crypto.h"
#include <sodium.h>

static const uint8_t voucher_domain[] = "sz/voucher";
enum { VOUCHER_AD_SIZE = sizeof(voucher_domain) - 1 + VOUCHER_PREFIX_SIZE };
_Static_assert(
    VOUCHER_KEY_SIZE == CRYPT_HEADER_SIZE + KEY_SIZE + CRYPT_RECORD_OVERHEAD,
    "Voucher holds one final encrypted package key"
);

VoucherResult seal_voucher(
    Voucher* voucher, const KeyPair* sender, const Key* package_key, const Key* shared_key
) {
    if (!voucher || !sender || !package_key || !shared_key || !voucher->package_size) {
        return VOUCHER_ERROR;
    }

    // Keep the caller's public fields unchanged until wrapping and signing both succeed.
    Voucher sealed = *voucher;
    sealed.sender = sender->pub;
    uint8_t ad[VOUCHER_AD_SIZE];
    memcpy(ad, voucher_domain, sizeof(voucher_domain) - 1);
    marshal_voucher_prefix(ad + sizeof(voucher_domain) - 1, &sealed);

    Buffer record = {
        sealed.encrypted_key + CRYPT_HEADER_SIZE,
        VOUCHER_KEY_SIZE - CRYPT_HEADER_SIZE, KEY_SIZE,
    };
    memcpy(record.b, package_key->b, KEY_SIZE);
    CryptCtx crypto = {0};
    VoucherResult result = VOUCHER_ERROR;
    if (crypt_init_encrypt(&crypto, sealed.encrypted_key, shared_key) == 0 &&
        encrypt(&crypto, &record, ad, sizeof(ad), true) == 0) {
        HashT hash = hash_voucher(&sealed);
        if (sign_hash(&sender->priv, &sealed.signature, &hash) == 0) {
            *voucher = sealed;
            result = VOUCHER_OK;
        }
    }

    sodium_memzero(&sealed, sizeof(sealed));
    crypt_clear(&crypto);
    return result;
}

VoucherResult open_voucher(
    Key* package_key, const Voucher* voucher, const Key* expected_sender,
    const Key* expected_recipient, uint64_t now, const Key* shared_key
) {
    if (!package_key || !voucher || !expected_sender || !expected_recipient || !shared_key ||
        !voucher->package_size || sodium_init() < 0 ||
        memcmp(voucher->sender.b, expected_sender->b, KEY_SIZE) != 0 ||
        memcmp(voucher->recipient.b, expected_recipient->b, KEY_SIZE) != 0) {
        return VOUCHER_ERROR;
    }
    if (now >= voucher->expires_at) {
        return VOUCHER_DENIED;
    }
    HashT hash = hash_voucher(voucher);
    if (!valid_signature(expected_sender, &voucher->signature, &hash)) {
        return VOUCHER_ERROR;
    }

    // Host input remains borrowed and untouched; only this small scratch record is decrypted.
    uint8_t encrypted[VOUCHER_KEY_SIZE], ad[VOUCHER_AD_SIZE];
    memcpy(encrypted, voucher->encrypted_key, sizeof(encrypted));
    memcpy(ad, voucher_domain, sizeof(voucher_domain) - 1);
    marshal_voucher_prefix(ad + sizeof(voucher_domain) - 1, voucher);
    Buffer record = {
        encrypted + CRYPT_HEADER_SIZE,
        VOUCHER_KEY_SIZE - CRYPT_HEADER_SIZE, VOUCHER_KEY_SIZE - CRYPT_HEADER_SIZE,
    };

    CryptCtx crypto = {0};
    VoucherResult result = VOUCHER_ERROR;
    if (crypt_init_decrypt(&crypto, encrypted, shared_key) == 0 &&
        decrypt(&crypto, &record, ad, sizeof(ad), true) == 0) {
        memcpy(package_key->b, record.b, KEY_SIZE);
        result = VOUCHER_OK;
    }

    sodium_memzero(encrypted, sizeof(encrypted));
    crypt_clear(&crypto);
    return result;
}
