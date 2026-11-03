/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "feed/voucher.h"
#include "crypto/crypto.h"
#include "sz_common/crypto.h"
#include "sz_common/hash.h"
#include <assert.h>
#include <sodium.h>

static KeyPair alice, bob, carol;
static Key alice_rx, alice_tx, bob_rx, bob_tx;
static const Key package_key = {{0x9a}};

static Voucher voucher_fields(void) {
    return (Voucher){
        .recipient = bob.pub, .package_hash = {{0x11}}, .package_size = 1024,
        .expires_at = 1000, .permission_hash = {{0x22}},
    };
}

static void expect_open_failure(
    const Voucher* voucher, const Key* sender, const Key* recipient,
    uint64_t now, const Key* key, VoucherResult expected
) {
    Key output = {{0xa5}}, before = output;
    uint8_t original[sizeof(*voucher)];
    memcpy(original, voucher, sizeof(original));

    assert(open_voucher(&output, voucher, sender, recipient, now, key) == expected);
    assert(memcmp(&output, &before, sizeof(output)) == 0);
    assert(memcmp(voucher, original, sizeof(original)) == 0);
}

static void voucher_round_trip(void) {
    Voucher voucher = voucher_fields();
    assert(seal_voucher(&voucher, &alice, &package_key, &alice_tx) == VOUCHER_OK);
    assert(memcmp(voucher.sender.b, alice.pub.b, KEY_SIZE) == 0);
    HashT hash = hash_voucher(&voucher);
    assert(valid_signature(&alice.pub, &voucher.signature, &hash));

    uint8_t wire[VOUCHER_SIZE];
    assert(marshal_voucher(wire, &voucher) == sizeof(wire));
    Voucher received;
    assert(unmarshal_voucher(wire, sizeof(wire), &received) == sizeof(wire));
    memset(wire, 0, sizeof(wire));
    Key decoded;
    assert(open_voucher(&decoded, &received, &alice.pub, &bob.pub, 999, &bob_rx) == VOUCHER_OK);
    assert(memcmp(decoded.b, package_key.b, KEY_SIZE) == 0);

    // Independently open the subsection: its only plaintext is the original 32-byte package key.
    assert(marshal_voucher(wire, &voucher) == sizeof(wire));
    static const uint8_t domain[] = "sz/voucher";
    uint8_t ad[sizeof(domain) - 1 + VOUCHER_PREFIX_SIZE], encrypted[VOUCHER_KEY_SIZE];
    memcpy(ad, domain, sizeof(domain) - 1);
    memcpy(ad + sizeof(domain) - 1, wire, VOUCHER_PREFIX_SIZE);
    memcpy(encrypted, received.encrypted_key, sizeof(encrypted));
    Buffer record = {
        encrypted + CRYPT_HEADER_SIZE,
        sizeof(encrypted) - CRYPT_HEADER_SIZE, sizeof(encrypted) - CRYPT_HEADER_SIZE,
    };
    CryptCtx crypto = {0};
    assert(crypt_init_decrypt(&crypto, encrypted, &bob_rx) == 0);
    assert(decrypt(&crypto, &record, ad, sizeof(ad), true) == 0);
    assert(record.size == KEY_SIZE && memcmp(record.b, package_key.b, KEY_SIZE) == 0);
    sodium_memzero(encrypted, sizeof(encrypted));

    // Sealing the same fields again refreshes only the wrapped key and signature.
    assert(seal_voucher(&voucher, &alice, &package_key, &alice_tx) == VOUCHER_OK);
    assert(memcmp(voucher.encrypted_key, received.encrypted_key, CRYPT_HEADER_SIZE) != 0);
    HashT fresh = hash_voucher(&voucher);
    assert(!hash_is_equal(&fresh, &hash));
    assert(open_voucher(&decoded, &voucher, &alice.pub, &bob.pub, 999, &bob_rx) == VOUCHER_OK);
    assert(memcmp(decoded.b, package_key.b, KEY_SIZE) == 0);
}

static void recipient_specific_wrapping(void) {
    Key carol_rx, carol_tx, sender_rx, sender_tx;
    assert(auth_session_keys(&sender_rx, &sender_tx, &alice, &carol.pub, false) == 0);
    assert(auth_session_keys(&carol_rx, &carol_tx, &carol, &alice.pub, true) == 0);
    Voucher to_bob = voucher_fields(), to_carol = voucher_fields();
    to_carol.recipient = carol.pub;
    assert(seal_voucher(&to_bob, &alice, &package_key, &alice_tx) == VOUCHER_OK);
    assert(seal_voucher(&to_carol, &alice, &package_key, &sender_tx) == VOUCHER_OK);
    assert(hash_is_equal(&to_bob.package_hash, &to_carol.package_hash));
    assert(to_bob.package_size == to_carol.package_size);

    Key decoded;
    assert(open_voucher(&decoded, &to_carol, &alice.pub, &carol.pub, 999, &carol_rx) == VOUCHER_OK);
    assert(memcmp(decoded.b, package_key.b, KEY_SIZE) == 0);
    expect_open_failure(&to_bob, &alice.pub, &carol.pub, 999, &carol_rx, VOUCHER_ERROR);
    expect_open_failure(&to_carol, &alice.pub, &carol.pub, 999, &bob_rx, VOUCHER_ERROR);
    expect_open_failure(&to_bob, &carol.pub, &bob.pub, 999, &bob_rx, VOUCHER_ERROR);
    sodium_memzero(&carol_rx, sizeof(carol_rx));
    sodium_memzero(&carol_tx, sizeof(carol_tx));
    sodium_memzero(&sender_rx, sizeof(sender_rx));
    sodium_memzero(&sender_tx, sizeof(sender_tx));
}

static void tampered_vouchers(void) {
    Voucher voucher = voucher_fields();
    assert(seal_voucher(&voucher, &alice, &package_key, &alice_tx) == VOUCHER_OK);
    uint8_t wire[VOUCHER_SIZE];
    assert(marshal_voucher(wire, &voucher) == sizeof(wire));
    for (size_t i = 4; i < sizeof(wire); i++) {
        wire[i] ^= 1;
        Voucher changed;
        assert(unmarshal_voucher(wire, sizeof(wire), &changed) == sizeof(wire));
        expect_open_failure(&changed, &alice.pub, &bob.pub, 0, &bob_rx, VOUCHER_ERROR);
        wire[i] ^= 1;
    }

    // A valid replacement signature cannot relabel an already wrapped key.
    for (int field = 0; field < 6; field++) {
        Voucher changed = voucher;
        const KeyPair* signer = &alice;
        switch (field) {
            case 0: {
                changed.sender = carol.pub;
                signer = &carol;
                break;
            }
            case 1: {
                changed.recipient = carol.pub;
                break;
            }
            case 2: {
                changed.package_hash.b[0] ^= 1;
                break;
            }
            case 3: {
                changed.package_size++;
                break;
            }
            case 4: {
                changed.expires_at++;
                break;
            }
            case 5: {
                changed.permission_hash.b[0] ^= 1;
                break;
            }
        }
        HashT hash = hash_voucher(&changed);
        assert(sign_hash(&signer->priv, &changed.signature, &hash) == 0);
        assert(valid_signature(&signer->pub, &changed.signature, &hash));
        expect_open_failure(&changed, &signer->pub, &changed.recipient, 999, &bob_rx, VOUCHER_ERROR);
    }

    // A signed MESSAGE record still fails: the key subsection must be one complete FINAL record.
    Voucher unfinished = voucher_fields();
    unfinished.sender = alice.pub;
    static const uint8_t domain[] = "sz/voucher";
    uint8_t ad[sizeof(domain) - 1 + VOUCHER_PREFIX_SIZE];
    memcpy(ad, domain, sizeof(domain) - 1);
    marshal_voucher_prefix(ad + sizeof(domain) - 1, &unfinished);
    CryptCtx crypto = {0};
    assert(crypt_init_encrypt(&crypto, unfinished.encrypted_key, &alice_tx) == 0);
    Buffer record = {
        unfinished.encrypted_key + CRYPT_HEADER_SIZE,
        VOUCHER_KEY_SIZE - CRYPT_HEADER_SIZE, KEY_SIZE,
    };
    memcpy(record.b, package_key.b, KEY_SIZE);
    assert(encrypt(&crypto, &record, ad, sizeof(ad), false) == 0);
    crypt_clear(&crypto);
    HashT hash = hash_voucher(&unfinished);
    assert(sign_hash(&alice.priv, &unfinished.signature, &hash) == 0);
    expect_open_failure(&unfinished, &alice.pub, &bob.pub, 999, &bob_rx, VOUCHER_ERROR);
}

static void expiry_boundaries(void) {
    const uint64_t deadlines[] = {0, 1000, UINT64_MAX};
    for (size_t i = 0; i < sizeof(deadlines) / sizeof(deadlines[0]); i++) {
        Voucher voucher = voucher_fields();
        voucher.expires_at = deadlines[i];
        assert(seal_voucher(&voucher, &alice, &package_key, &alice_tx) == VOUCHER_OK);
        Key decoded;
        if (deadlines[i]) {
            assert(open_voucher(&decoded, &voucher, &alice.pub, &bob.pub,
                deadlines[i] - 1, &bob_rx) == VOUCHER_OK);
            assert(memcmp(decoded.b, package_key.b, KEY_SIZE) == 0);
        }
        expect_open_failure(&voucher, &alice.pub, &bob.pub, deadlines[i], &bob_rx, VOUCHER_DENIED);
        if (deadlines[i] < UINT64_MAX) {
            expect_open_failure(&voucher, &alice.pub, &bob.pub,
                deadlines[i] + 1, &bob_rx, VOUCHER_DENIED);
        }
    }
}

static void invalid_inputs(void) {
    Voucher voucher = voucher_fields();
    uint8_t before[sizeof(voucher)];
    memcpy(before, &voucher, sizeof(before));
    assert(seal_voucher(NULL, &alice, &package_key, &alice_tx) == VOUCHER_ERROR);
    assert(seal_voucher(&voucher, NULL, &package_key, &alice_tx) == VOUCHER_ERROR);
    assert(seal_voucher(&voucher, &alice, NULL, &alice_tx) == VOUCHER_ERROR);
    assert(seal_voucher(&voucher, &alice, &package_key, NULL) == VOUCHER_ERROR);
    assert(memcmp(&voucher, before, sizeof(voucher)) == 0);
    voucher.package_size = 0;
    memcpy(before, &voucher, sizeof(before));
    assert(seal_voucher(&voucher, &alice, &package_key, &alice_tx) == VOUCHER_ERROR);
    assert(memcmp(&voucher, before, sizeof(voucher)) == 0);

    voucher = voucher_fields();
    assert(seal_voucher(&voucher, &alice, &package_key, &alice_tx) == VOUCHER_OK);
    Key output = {{0xa5}}, unchanged = output;
    assert(open_voucher(NULL, &voucher, &alice.pub, &bob.pub, 999, &bob_rx) == VOUCHER_ERROR);
    assert(open_voucher(&output, NULL, &alice.pub, &bob.pub, 999, &bob_rx) == VOUCHER_ERROR);
    assert(open_voucher(&output, &voucher, NULL, &bob.pub, 999, &bob_rx) == VOUCHER_ERROR);
    assert(open_voucher(&output, &voucher, &alice.pub, NULL, 999, &bob_rx) == VOUCHER_ERROR);
    assert(open_voucher(&output, &voucher, &alice.pub, &bob.pub, 999, NULL) == VOUCHER_ERROR);
    assert(memcmp(&output, &unchanged, sizeof(output)) == 0);
    voucher.package_size = 0;
    expect_open_failure(&voucher, &alice.pub, &bob.pub, 999, &bob_rx, VOUCHER_ERROR);
}

int main(void) {
    assert(new_keypair(&alice) == 0 && new_keypair(&bob) == 0 && new_keypair(&carol) == 0);
    assert(auth_session_keys(&alice_rx, &alice_tx, &alice, &bob.pub, false) == 0);
    assert(auth_session_keys(&bob_rx, &bob_tx, &bob, &alice.pub, true) == 0);
    voucher_round_trip();
    recipient_specific_wrapping();
    tampered_vouchers();
    expiry_boundaries();
    invalid_inputs();
    sodium_memzero(&alice, sizeof(alice));
    sodium_memzero(&bob, sizeof(bob));
    sodium_memzero(&carol, sizeof(carol));
    sodium_memzero(&alice_rx, sizeof(alice_rx));
    sodium_memzero(&alice_tx, sizeof(alice_tx));
    sodium_memzero(&bob_rx, sizeof(bob_rx));
    sodium_memzero(&bob_tx, sizeof(bob_tx));
    return 0;
}
