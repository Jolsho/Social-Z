/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "sz_common/codec.h"
#include "sz_common/crypto.h"
#include "sz_common/hash.h"
#include <assert.h>

static void exact_format(void) {
    _Static_assert(VOUCHER_PREFIX_SIZE == 212 && VOUCHER_SIZE == 349, "Voucher wire sizes");
    Voucher voucher = {
        .package_size = UINT64_C(0x0102030405060708),
        .expires_at = UINT64_C(0x1112131415161718),
    };
    uint8_t expected[349] = {0, 1, 0, 9};
    for (size_t i = 0; i < KEY_SIZE; i++) {
        voucher.sender.b[i] = expected[4 + i] = (uint8_t)i;
        voucher.recipient.b[i] = expected[36 + i] = (uint8_t)(0x20 + i);
        voucher.package_hash.b[i] = expected[68 + i] = (uint8_t)(0x40 + i);
        voucher.permission_hash.b[i] = expected[116 + i] = (uint8_t)(0x60 + i);
        voucher.source_peer_key.b[i] = expected[148 + i] = (uint8_t)(0xe0 + i);
        voucher.source_label.b[i] = expected[180 + i] = (uint8_t)(0x10 + i);
    }
    for (size_t i = 0; i < 8; i++) {
        expected[100 + i] = (uint8_t)(1 + i);
        expected[108 + i] = (uint8_t)(0x11 + i);
    }
    for (size_t i = 0; i < VOUCHER_KEY_SIZE; i++) {
        voucher.encrypted_key[i] = expected[212 + i] = (uint8_t)(0x80 + i);
    }
    for (size_t i = 0; i < SIGNATURE_SIZE; i++) {
        voucher.signature.b[i] = expected[285 + i] = (uint8_t)(0xc0 + i);
    }

    uint8_t wire[VOUCHER_SIZE + 16];
    memset(wire, 0xa5, sizeof(wire));
    assert(marshal_voucher(wire, &voucher) == VOUCHER_SIZE);
    assert(memcmp(wire, expected, sizeof(expected)) == 0);
    for (size_t i = VOUCHER_SIZE; i < sizeof(wire); i++) {
        assert(wire[i] == 0xa5); // A following session ID or inbox record is not part of this voucher.
    }

    Voucher decoded;
    assert(unmarshal_voucher(wire, sizeof(wire), &decoded) == VOUCHER_SIZE);
    memset(wire, 0, sizeof(wire)); // Decode copies the encrypted key, rather than retaining host input.
    assert(marshal_voucher(wire, &decoded) == VOUCHER_SIZE);
    assert(memcmp(wire, expected, sizeof(expected)) == 0);

    static const uint8_t domain[] = "sz/voucher";
    Hasher hasher = new_hasher();
    hash_update(&hasher, domain, sizeof(domain) - 1);
    hash_update(&hasher, expected, sizeof(expected) - SIGNATURE_SIZE);
    HashT expected_hash = hash_finalize(&hasher);
    HashT actual_hash = hash_voucher(&voucher);
    assert(hash_is_equal(&actual_hash, &expected_hash));

    // Native padding must affect neither the canonical encoding nor its signing hash.
    Voucher padded;
    memset(&padded, 0xa5, sizeof(padded));
    padded.sender = voucher.sender;
    padded.recipient = voucher.recipient;
    padded.package_hash = voucher.package_hash;
    padded.package_size = voucher.package_size;
    padded.expires_at = voucher.expires_at;
    padded.permission_hash = voucher.permission_hash;
    padded.source_peer_key = voucher.source_peer_key;
    padded.source_label = voucher.source_label;
    memcpy(padded.encrypted_key, voucher.encrypted_key, VOUCHER_KEY_SIZE);
    padded.signature = voucher.signature;
    assert(marshal_voucher(wire, &padded) == VOUCHER_SIZE);
    assert(memcmp(wire, expected, sizeof(expected)) == 0);
    actual_hash = hash_voucher(&padded);
    assert(hash_is_equal(&actual_hash, &expected_hash));

    const uint64_t values[] = {0, UINT64_C(0x100000000), UINT64_MAX};
    for (size_t i = 0; i < sizeof(values) / sizeof(values[0]); i++) {
        voucher.package_size = voucher.expires_at = values[i];
        assert(marshal_voucher(wire, &voucher) == VOUCHER_SIZE);
        assert(unmarshal_voucher(wire, VOUCHER_SIZE, &decoded) == VOUCHER_SIZE);
        assert(decoded.package_size == values[i] && decoded.expires_at == values[i]);
    }
}

static void partial_and_invalid_records(void) {
    Voucher voucher = {0}, output;
    uint8_t wire[VOUCHER_SIZE];
    assert(marshal_voucher(wire, &voucher) == sizeof(wire));
    memset(&output, 0xa5, sizeof(output));
    uint8_t before[sizeof(output)];
    memcpy(before, &output, sizeof(before));

    for (size_t size = 0; size < sizeof(wire); size++) {
        assert(unmarshal_voucher(wire, size, &output) == 0);
        assert(memcmp(&output, before, sizeof(output)) == 0);
    }
    for (size_t i = 0; i < 4; i++) {
        wire[i] ^= 1;
        assert(unmarshal_voucher(wire, sizeof(wire), &output) == 0);
        assert(memcmp(&output, before, sizeof(output)) == 0);
        wire[i] ^= 1;
    }
    assert(unmarshal_voucher(NULL, sizeof(wire), &output) == 0);
    assert(unmarshal_voucher(wire, sizeof(wire), NULL) == 0);
    assert(marshal_voucher(NULL, &voucher) == 0);
    memset(wire, 0xa5, sizeof(wire));
    assert(marshal_voucher(wire, NULL) == 0);
    for (size_t i = 0; i < sizeof(wire); i++) {
        assert(wire[i] == 0xa5);
    }
}

static void signed_fields(void) {
    KeyPair sender;
    assert(new_keypair(&sender) == 0);
    Voucher voucher = {.sender = sender.pub};
    HashT original = hash_voucher(&voucher);
    assert(sign_hash(&sender.priv, &voucher.signature, &original) == 0);
    assert(valid_signature(&sender.pub, &voucher.signature, &original));
    uint8_t wire[VOUCHER_SIZE];
    assert(marshal_voucher(wire, &voucher) == sizeof(wire));

    // Every payload byte is signed, including the formerly omitted size and new permission binding.
    for (size_t i = 4; i < sizeof(wire); i++) {
        wire[i] ^= 1;
        Voucher changed;
        assert(unmarshal_voucher(wire, sizeof(wire), &changed) == sizeof(wire));
        HashT hash = hash_voucher(&changed);
        assert(hash_is_equal(&hash, &original) == (i >= sizeof(wire) - SIGNATURE_SIZE));
        assert(!valid_signature(&sender.pub, &changed.signature, &hash));
        wire[i] ^= 1;
    }
}

int main(void) {
    exact_format();
    partial_and_invalid_records();
    signed_fields();
    return 0;
}
