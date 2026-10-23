/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "permissions/permission_body.h"
#include "crypto/crypto.h"
#include <sodium.h>

static const uint8_t body_domain[] = "sz/permission-body";
enum {
    BODY_FIELDS_SIZE = 2 + 3 * HASH_SIZE,
    BODY_PLAINTEXT_SIZE = PERM_DATA_SIZE - CRYPT_HEADER_SIZE - CRYPT_RECORD_OVERHEAD,
    BODY_AD_SIZE = sizeof(body_domain) - 1 + 2 * KEY_SIZE + 2 + NONCE_SIZE,
};
_Static_assert(BODY_FIELDS_SIZE <= BODY_PLAINTEXT_SIZE, "Permission body capacity");

static void permission_body_associated_data(
    uint8_t out[BODY_AD_SIZE], const Perm* permission
) {
    memcpy(out, body_domain, sizeof(body_domain) - 1);
    out += sizeof(body_domain) - 1;

    // Match the public wire prefix; the encrypted body and signature are not part of this AD.
    memcpy(out, permission->giver.b, KEY_SIZE);
    memcpy(out + 32, permission->recipient.b, KEY_SIZE);
    out[64] = (uint8_t)((uint16_t)permission->kind >> 8);
    out[65] = (uint8_t)permission->kind;
    memcpy(out + 66, permission->nonce.b, NONCE_SIZE);
}

int encrypt_permission_body(Perm* permission, const PermissionBody* body, const Key* key) {
    if (!permission || !body || !key ||
        (permission->kind != PERMISSION_CONTACT && permission->kind != PERMISSION_FEED)) {
        return -1;
    }

    uint8_t encrypted[PERM_DATA_SIZE] = {0};
    Buffer record = {
        encrypted + CRYPT_HEADER_SIZE, PERM_DATA_SIZE - CRYPT_HEADER_SIZE, BODY_PLAINTEXT_SIZE,
    };
    uint8_t ad[BODY_AD_SIZE];
    CryptCtx crypto = {0};
    int result = -1;

    // Version:u16, source:32, destination:32, invitation:32; remaining plaintext stays zero.
    record.b[1] = 1;
    memcpy(record.b + 2, body->source_feed_id.b, HASH_SIZE);
    memcpy(record.b + 34, body->destination_feed_id.b, HASH_SIZE);
    memcpy(record.b + 66, body->invitation_hash.b, HASH_SIZE);
    if (permission->kind == PERMISSION_CONTACT &&
        !sodium_is_zero(record.b + 2, BODY_FIELDS_SIZE - 2)) {
        goto done;
    }

    permission_body_associated_data(ad, permission);
    if (crypt_init_encrypt(&crypto, encrypted, key) == 0 &&
        encrypt(&crypto, &record, ad, sizeof(ad), true) == 0) {
        // Publish only the complete ciphertext; existing permission fields stay untouched.
        memcpy(permission->data, encrypted, sizeof(encrypted));
        result = 0;
    }

done:
    sodium_memzero(encrypted, sizeof(encrypted));
    crypt_clear(&crypto);
    return result;
}

int decrypt_permission_body(PermissionBody* body, const Perm* permission, const Key* key) {
    if (!body || !permission || !key ||
        (permission->kind != PERMISSION_CONTACT && permission->kind != PERMISSION_FEED)) {
        return -1;
    }

    uint8_t encrypted[PERM_DATA_SIZE];
    memcpy(encrypted, permission->data, sizeof(encrypted));
    Buffer record = {
        encrypted + CRYPT_HEADER_SIZE,
        PERM_DATA_SIZE - CRYPT_HEADER_SIZE, PERM_DATA_SIZE - CRYPT_HEADER_SIZE,
    };
    uint8_t ad[BODY_AD_SIZE];
    CryptCtx crypto = {0};
    int result = -1;

    permission_body_associated_data(ad, permission);
    if (crypt_init_decrypt(&crypto, encrypted, key) != 0 ||
        decrypt(&crypto, &record, ad, sizeof(ad), true) != 0 ||
        record.b[0] != 0 || record.b[1] != 1) {
        goto done;
    }

    // Reject unsupported fields, including feed metadata on a CONTACT grant.
    size_t used = permission->kind == PERMISSION_CONTACT ? 2 : BODY_FIELDS_SIZE;
    if (!sodium_is_zero(record.b + used, record.size - used)) {
        goto done;
    }

    PermissionBody parsed;
    memcpy(parsed.source_feed_id.b, record.b + 2, HASH_SIZE);
    memcpy(parsed.destination_feed_id.b, record.b + 34, HASH_SIZE);
    memcpy(parsed.invitation_hash.b, record.b + 66, HASH_SIZE);
    *body = parsed;
    sodium_memzero(&parsed, sizeof(parsed));
    result = 0;

done:
    sodium_memzero(encrypted, sizeof(encrypted));
    crypt_clear(&crypto);
    return result;
}
