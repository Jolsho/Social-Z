/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "permissions/permission_body.h"
#include "crypto/crypto.h"
#include "sz_common/crypto.h"
#include "sz_common/hash.h"
#include <assert.h>
#include <sodium.h>

enum { PLAINTEXT_SIZE = PERM_DATA_SIZE - CRYPT_HEADER_SIZE - CRYPT_RECORD_OVERHEAD };
static const uint8_t domain[] = "sz/permission-body";

// Independently construct AD from the public wire prefix, rather than native struct bytes.
static size_t associated_data(uint8_t* ad, const Perm* permission) {
    uint8_t wire[PERMISSION_SIZE];
    assert(marshal_perm(wire, permission) == sizeof(wire));
    memcpy(ad, domain, sizeof(domain) - 1);
    memcpy(ad + sizeof(domain) - 1, wire, 74);
    return sizeof(domain) - 1 + 74;
}

static void reject_body(const Perm* permission, const Key* key) {
    PermissionBody output;
    memset(&output, 0xa5, sizeof(output));
    PermissionBody before = output;
    Perm unchanged = *permission;
    assert(decrypt_permission_body(&output, permission, key) == -1);
    assert(memcmp(&output, &before, sizeof(output)) == 0);
    assert(memcmp(permission->data, unchanged.data, PERM_DATA_SIZE) == 0);
}

static void round_trip(PermissionKind kind) {
    KeyPair giver, recipient;
    assert(new_keypair(&giver) == 0);
    assert(new_keypair(&recipient) == 0);
    Key giver_rx, giver_tx, recipient_rx, recipient_tx;
    assert(auth_session_keys(&giver_rx, &giver_tx, &giver, &recipient.pub, false) == 0);
    assert(auth_session_keys(&recipient_rx, &recipient_tx, &recipient, &giver.pub, true) == 0);
    assert(memcmp(giver_tx.b, recipient_rx.b, KEY_SIZE) == 0);

    Perm permission = {
        .giver = giver.pub, .recipient = recipient.pub, .kind = kind, .nonce = {{3}},
    };
    PermissionBody body = {0};
    uint8_t expected[PLAINTEXT_SIZE] = {0};
    expected[1] = 1;
    if (kind == PERMISSION_FEED) {
        memset(body.source_feed_id.b, 0x11, HASH_SIZE);
        memset(body.destination_feed_id.b, 0x22, HASH_SIZE);
        memset(body.invitation_hash.b, 0x33, HASH_SIZE);
        memset(expected + 2, 0x11, 32);
        memset(expected + 34, 0x22, 32);
        memset(expected + 66, 0x33, 32);
    }
    uint8_t before[PERMISSION_SIZE], wire[PERMISSION_SIZE];
    assert(marshal_perm(before, &permission) == sizeof(before));
    assert(encrypt_permission_body(&permission, &body, &giver_tx) == 0);
    assert(marshal_perm(wire, &permission) == sizeof(wire));
    assert(memcmp(wire, before, 74) == 0);
    assert(memcmp(wire + 330, before + 330, SIGNATURE_SIZE) == 0);

    // Inspect the exact plaintext and padding using the existing generic decryptor.
    uint8_t raw[PERM_DATA_SIZE], ad[sizeof(domain) - 1 + 74];
    memcpy(raw, permission.data, sizeof(raw));
    size_t ad_size = associated_data(ad, &permission);
    CryptCtx crypto = {0};
    Buffer record = {raw + CRYPT_HEADER_SIZE, sizeof(raw) - CRYPT_HEADER_SIZE,
                     sizeof(raw) - CRYPT_HEADER_SIZE};
    assert(crypt_init_decrypt(&crypto, raw, &recipient_rx) == 0);
    assert(decrypt(&crypto, &record, ad, ad_size, true) == 0);
    assert(record.size == sizeof(expected));
    assert(memcmp(record.b, expected, sizeof(expected)) == 0);

    HashT hash = hash_perm(&permission);
    assert(sign_hash(&giver.priv, &permission.signature, &hash) == 0);
    assert(marshal_perm(wire, &permission) == sizeof(wire));
    Perm received = {0};
    assert(unmarshal_perm(wire, sizeof(wire), &received) == sizeof(wire));
    hash = hash_perm(&received);
    assert(valid_signature(&giver.pub, &received.signature, &hash));
    PermissionBody decoded;
    assert(decrypt_permission_body(&decoded, &received, &recipient_rx) == 0);
    assert(memcmp(&decoded, &body, sizeof(body)) == 0);

    // Re-encrypting uses a fresh stream header, even with identical outer fields and plaintext.
    assert(encrypt_permission_body(&permission, &body, &giver_tx) == 0);
    assert(memcmp(permission.data, received.data, PERM_DATA_SIZE) != 0);
    assert(decrypt_permission_body(&decoded, &permission, &recipient_rx) == 0);
    assert(memcmp(&decoded, &body, sizeof(body)) == 0);
    sodium_memzero(&giver, sizeof(giver));
    sodium_memzero(&recipient, sizeof(recipient));
    sodium_memzero(&giver_rx, sizeof(giver_rx));
    sodium_memzero(&giver_tx, sizeof(giver_tx));
    sodium_memzero(&recipient_rx, sizeof(recipient_rx));
    sodium_memzero(&recipient_tx, sizeof(recipient_tx));
}

static void tampered_permissions(void) {
    Key key = {{7}}, wrong = {{8}};
    Perm permission = {.kind = PERMISSION_FEED};
    PermissionBody body = {.source_feed_id = {{1}}, .destination_feed_id = {{2}}};
    assert(encrypt_permission_body(&permission, &body, &key) == 0);
    reject_body(&permission, &wrong);

    for (size_t i = 0; i < PERM_DATA_SIZE; i++) {
        Perm changed = permission;
        changed.data[i] ^= 1;
        reject_body(&changed, &key);
    }
    for (int field = 0; field < 4; field++) {
        Perm changed = permission;
        switch (field) {
            case 0: changed.giver.b[0] ^= 1; break;
            case 1: changed.recipient.b[0] ^= 1; break;
            case 2: changed.kind = PERMISSION_CONTACT; break;
            case 3: changed.nonce.b[0] ^= 1; break;
        }
        reject_body(&changed, &key);
    }
}

static void malformed_plaintext(void) {
    // Authenticate malformed plaintext to exercise format validation after successful decryption.
    Key key = {{7}};
    for (int failure = 0; failure < 9; failure++) {
        Perm permission = {.kind = PERMISSION_FEED};
        uint8_t plaintext[PLAINTEXT_SIZE] = {0};
        plaintext[1] = 1;
        switch (failure) {
            case 0: plaintext[1] = 0; break;
            case 1: plaintext[1] = 2; break;
            case 2: plaintext[0] = 1; break;
            case 3: plaintext[98] = 1; break;
            case 4: plaintext[PLAINTEXT_SIZE - 1] = 1; break;
            case 5:
            case 6:
            case 7:
                permission.kind = PERMISSION_CONTACT;
                plaintext[2 + (failure - 5) * HASH_SIZE] = 1;
                break;
            case 8: break; // Correct bytes, but a non-final encrypted record.
        }
        uint8_t ad[sizeof(domain) - 1 + 74];
        size_t ad_size = associated_data(ad, &permission);
        CryptCtx crypto = {0};
        assert(crypt_init_encrypt(&crypto, permission.data, &key) == 0);
        Buffer record = {
            permission.data + CRYPT_HEADER_SIZE,
            PERM_DATA_SIZE - CRYPT_HEADER_SIZE, sizeof(plaintext),
        };
        memcpy(record.b, plaintext, sizeof(plaintext));
        assert(encrypt(&crypto, &record, ad, ad_size, failure != 8) == 0);
        crypt_clear(&crypto);
        reject_body(&permission, &key);
    }
}

static void invalid_inputs(void) {
    Key key = {{7}};
    PermissionBody body = {0};
    Perm permission = {.kind = PERMISSION_CONTACT};
    memset(permission.data, 0xa5, PERM_DATA_SIZE);
    uint8_t before[PERM_DATA_SIZE];
    memcpy(before, permission.data, sizeof(before));
    for (int field = 0; field < 3; field++) {
        PermissionBody invalid = {0};
        if (field == 0) {
            invalid.source_feed_id.b[0] = 1;
        } else if (field == 1) {
            invalid.destination_feed_id.b[0] = 1;
        } else {
            invalid.invitation_hash.b[0] = 1;
        }
        assert(encrypt_permission_body(&permission, &invalid, &key) == -1);
        assert(memcmp(permission.data, before, sizeof(before)) == 0);
    }
    permission.kind = (PermissionKind)3;
    assert(encrypt_permission_body(&permission, &body, &key) == -1);
    reject_body(&permission, &key);
    assert(encrypt_permission_body(NULL, &body, &key) == -1);
    assert(encrypt_permission_body(&permission, NULL, &key) == -1);
    assert(encrypt_permission_body(&permission, &body, NULL) == -1);
    assert(memcmp(permission.data, before, sizeof(before)) == 0);
    assert(decrypt_permission_body(NULL, &permission, &key) == -1);
    assert(decrypt_permission_body(&body, NULL, &key) == -1);
    assert(decrypt_permission_body(&body, &permission, NULL) == -1);
}

int main(void) {
    round_trip(PERMISSION_CONTACT);
    round_trip(PERMISSION_FEED);
    tampered_permissions();
    malformed_plaintext();
    invalid_inputs();
    return 0;
}
