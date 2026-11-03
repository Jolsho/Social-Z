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
    uint8_t expected[309] = {0};
    expected[65] = 2; // Public kind is a big-endian u16, not the native enum representation.
    for (size_t i = 0; i < KEY_SIZE; i++) {
        permission.giver.b[i] = expected[i] = (uint8_t)i;
        permission.recipient.b[i] = expected[32 + i] = (uint8_t)(0x40 + i);
    }
    for (size_t i = 0; i < NONCE_SIZE; i++) {
        permission.nonce.b[i] = expected[66 + i] = (uint8_t)(0x80 + i);
    }
    for (size_t i = 0; i < HASH_SIZE; i++) {
        permission.contact_hash.b[i] = expected[74 + i] = (uint8_t)(0xc0 + i);
    }
    for (size_t i = 0; i < PERM_DATA_SIZE; i++) {
        permission.data[i] = expected[106 + i] = (uint8_t)i;
    }
    for (size_t i = 0; i < SIGNATURE_SIZE; i++) {
        permission.signature.b[i] = expected[245 + i] = (uint8_t)(0xa0 + i);
    }

    uint8_t wire[FEED_PERMISSION_SIZE];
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
    padded.contact_hash = permission.contact_hash;
    memcpy(padded.data, permission.data, PERM_DATA_SIZE);
    padded.signature = permission.signature;
    assert(marshal_perm(wire, &padded) == sizeof(wire));
    assert(memcmp(wire, expected, sizeof(wire)) == 0);
    actual_hash = hash_perm(&padded);
    assert(hash_is_equal(&actual_hash, &expected_hash));

    permission.kind = PERMISSION_CONTACT;
    uint8_t contact[CONTACT_PERMISSION_SIZE];
    assert(marshal_perm(contact, &permission) == sizeof(contact));
    assert(contact[65] == 1);
    assert(memcmp(contact + 74, permission.signature.b, SIGNATURE_SIZE) == 0);
    assert(unmarshal_perm(contact, sizeof(contact), &decoded) == sizeof(contact));
    assert(decoded.kind == PERMISSION_CONTACT);
    const HashT empty = {0};
    assert(hash_is_equal(&decoded.contact_hash, &empty));
    for (size_t i = 0; i < PERM_DATA_SIZE; i++) {
        assert(decoded.data[i] == 0);
    }

    hasher = new_hasher();
    hash_update(&hasher, contact, sizeof(contact) - SIGNATURE_SIZE);
    expected_hash = hash_finalize(&hasher);
    actual_hash = hash_perm(&permission);
    assert(hash_is_equal(&actual_hash, &expected_hash));
    // Unused CONTACT fields are neither encoded nor signed.
    permission.data[0] ^= 1;
    permission.contact_hash.b[0] ^= 1;
    actual_hash = hash_perm(&permission);
    assert(hash_is_equal(&actual_hash, &expected_hash));
}

static void malformed_records(void) {
    Perm permission = {.kind = PERMISSION_FEED};
    uint8_t wire[FEED_PERMISSION_SIZE + 1];
    assert(marshal_perm(wire, &permission) == FEED_PERMISSION_SIZE);
    Perm output;
    memset(&output, 0xa5, sizeof(output));
    uint8_t before[sizeof(output)];
    memcpy(before, &output, sizeof(before));

    for (size_t size = 0; size < FEED_PERMISSION_SIZE; size++) {
        assert(unmarshal_perm(wire, size, &output) == 0);
        assert(memcmp(&output, before, sizeof(output)) == 0);
    }
    assert(unmarshal_perm(wire, sizeof(wire), &output) == FEED_PERMISSION_SIZE);
    memcpy(&output, before, sizeof(output));
    assert(unmarshal_perm(NULL, FEED_PERMISSION_SIZE, &output) == 0);
    assert(unmarshal_perm(wire, FEED_PERMISSION_SIZE, NULL) == 0);

    const uint16_t invalid[] = {0, 3, 256, UINT16_MAX};
    for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); i++) {
        wire[64] = (uint8_t)(invalid[i] >> 8);
        wire[65] = (uint8_t)invalid[i];
        assert(unmarshal_perm(wire, FEED_PERMISSION_SIZE, &output) == 0);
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

static void signed_fields(PermissionKind kind) {
    KeyPair identity;
    assert(new_keypair(&identity) == 0);
    Perm permission = {.giver = identity.pub, .kind = kind};
    HashT original = hash_perm(&permission);
    assert(sign_hash(&identity.priv, &permission.signature, &original) == 0);
    assert(valid_signature(&identity.pub, &permission.signature, &original));

    for (int field = 0; field < (kind == PERMISSION_FEED ? 6 : 4); field++) {
        Perm changed = permission;
        switch (field) {
            case 0: changed.giver.b[0] ^= 1; break;
            case 1: changed.recipient.b[0] ^= 1; break;
            case 2:
                changed.kind = kind == PERMISSION_CONTACT ? PERMISSION_FEED : PERMISSION_CONTACT;
                break;
            case 3: changed.nonce.b[0] ^= 1; break;
            case 4: changed.contact_hash.b[0] ^= 1; break;
            case 5: changed.data[PERM_DATA_SIZE - 1] ^= 1; break;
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
    signed_fields(PERMISSION_CONTACT);
    signed_fields(PERMISSION_FEED);
    return 0;
}
