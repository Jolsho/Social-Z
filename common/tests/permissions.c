/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "sz_common/codec.h"
#include "sz_common/crypto.h"
#include "sz_common/hash.h"
#include <assert.h>

static void exact_format(void) {
    Perm permission = {.kind = PERMISSION_FEED};
    uint8_t expected[394] = {0};
    expected[65] = 2; // Public kind is a big-endian u16, not the native enum representation.
    for (size_t i = 0; i < KEY_SIZE; i++) {
        permission.giver.b[i] = expected[i] = (uint8_t)i;
        permission.recipient.b[i] = expected[32 + i] = (uint8_t)(0x40 + i);
    }
    for (size_t i = 0; i < NONCE_SIZE; i++) {
        permission.nonce.b[i] = expected[66 + i] = (uint8_t)(0x80 + i);
    }
    for (size_t i = 0; i < PERM_DATA_SIZE; i++) {
        permission.data[i] = expected[74 + i] = (uint8_t)i;
    }
    for (size_t i = 0; i < SIGNATURE_SIZE; i++) {
        permission.signature.b[i] = expected[330 + i] = (uint8_t)(0xa0 + i);
    }

    uint8_t wire[PERMISSION_SIZE];
    assert(sizeof(wire) == sizeof(expected));
    assert(marshal_perm(wire, &permission) == sizeof(wire));
    assert(memcmp(wire, expected, sizeof(wire)) == 0);

    // The signing preimage is exactly the encoded record without its signature.
    Hasher hasher = new_hasher();
    hash_update(&hasher, expected, sizeof(expected) - SIGNATURE_SIZE);
    HashT expected_hash = hash_finalize(&hasher);
    HashT actual_hash = hash_perm(&permission);
    assert(hash_is_equal(&actual_hash, &expected_hash));

    Perm decoded = {0};
    assert(unmarshal_perm(wire, sizeof(wire), &decoded) == sizeof(wire));
    memset(wire, 0, sizeof(wire)); // Decoded fields do not borrow the input.
    assert(marshal_perm(wire, &decoded) == sizeof(wire));
    assert(memcmp(wire, expected, sizeof(wire)) == 0);

    // Native padding must affect neither the wire bytes nor the permission hash.
    Perm padded;
    memset(&padded, 0xa5, sizeof(padded));
    padded.giver = permission.giver;
    padded.recipient = permission.recipient;
    padded.kind = permission.kind;
    padded.nonce = permission.nonce;
    memcpy(padded.data, permission.data, PERM_DATA_SIZE);
    padded.signature = permission.signature;
    assert(marshal_perm(wire, &padded) == sizeof(wire));
    assert(memcmp(wire, expected, sizeof(wire)) == 0);
    actual_hash = hash_perm(&padded);
    assert(hash_is_equal(&actual_hash, &expected_hash));

    permission.kind = PERMISSION_CONTACT;
    expected[65] = 1;
    assert(marshal_perm(wire, &permission) == sizeof(wire));
    assert(memcmp(wire, expected, sizeof(wire)) == 0);
    assert(unmarshal_perm(wire, sizeof(wire), &decoded) == sizeof(wire));
    assert(decoded.kind == PERMISSION_CONTACT);
}

static void malformed_records(void) {
    Perm permission = {.kind = PERMISSION_CONTACT};
    uint8_t wire[PERMISSION_SIZE + 1];
    assert(marshal_perm(wire, &permission) == PERMISSION_SIZE);
    Perm output;
    memset(&output, 0xa5, sizeof(output));
    uint8_t before[sizeof(output)];
    memcpy(before, &output, sizeof(before));

    for (size_t size = 0; size < PERMISSION_SIZE; size++) {
        assert(unmarshal_perm(wire, size, &output) == 0);
        assert(memcmp(&output, before, sizeof(output)) == 0);
    }
    assert(unmarshal_perm(wire, sizeof(wire), &output) == 0);
    assert(unmarshal_perm(NULL, PERMISSION_SIZE, &output) == 0);
    assert(unmarshal_perm(wire, PERMISSION_SIZE, NULL) == 0);

    const uint16_t invalid[] = {0, 3, 256, UINT16_MAX};
    for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); i++) {
        wire[64] = (uint8_t)(invalid[i] >> 8);
        wire[65] = (uint8_t)invalid[i];
        assert(unmarshal_perm(wire, PERMISSION_SIZE, &output) == 0);
        assert(memcmp(&output, before, sizeof(output)) == 0);
    }

    permission.kind = (PermissionKind)3;
    memset(wire, 0xa5, sizeof(wire));
    assert(marshal_perm(wire, &permission) == 0);
    assert(marshal_perm(wire, NULL) == 0);
    assert(marshal_perm(NULL, &permission) == 0);
    for (size_t i = 0; i < sizeof(wire); i++) {
        assert(wire[i] == 0xa5);
    }
}

static void signed_fields(void) {
    KeyPair identity;
    assert(new_keypair(&identity) == 0);
    Perm permission = {.giver = identity.pub, .kind = PERMISSION_CONTACT};
    HashT original = hash_perm(&permission);
    assert(sign_hash(&identity.priv, &permission.signature, &original) == 0);
    assert(valid_signature(&identity.pub, &permission.signature, &original));

    for (int field = 0; field < 5; field++) {
        Perm changed = permission;
        switch (field) {
            case 0: changed.giver.b[0] ^= 1; break;
            case 1: changed.recipient.b[0] ^= 1; break;
            case 2: changed.kind = PERMISSION_FEED; break;
            case 3: changed.nonce.b[0] ^= 1; break;
            case 4: changed.data[PERM_DATA_SIZE - 1] ^= 1; break;
        }
        HashT hash = hash_perm(&changed);
        assert(!hash_is_equal(&hash, &original));
        assert(!valid_signature(&identity.pub, &changed.signature, &hash));
    }

    permission.signature.b[0] ^= 1;
    HashT hash = hash_perm(&permission);
    assert(hash_is_equal(&hash, &original)); // The signature is not part of its own preimage.
    assert(!valid_signature(&identity.pub, &permission.signature, &hash));
}

int main(void) {
    exact_format();
    malformed_records();
    signed_fields();
    return 0;
}
