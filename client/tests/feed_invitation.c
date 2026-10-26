/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "feed/invitation.h"
#include "permissions/permission_body.h"
#include "crypto/crypto.h"
#include "sz_common/crypto.h"
#include "sz_common/hash.h"
#include <assert.h>
#include <sodium.h>

static const uint8_t domain[] = "sz/feed-invitation";
static const HashT source_feed = {{0x42}};
static KeyPair alice, bob;
static Key alice_rx, alice_tx, bob_rx, bob_tx;

static void reject_invitation(
    const FeedInvitation* invitation, const Key* sender, const Key* recipient, const Key* key
) {
    HashT output = {{0xa5}}, before = output;
    FeedInvitation original = *invitation;
    assert(open_feed_invitation(&output, invitation, sender, recipient, key) == -1);
    assert(memcmp(output.b, before.b, HASH_SIZE) == 0);
    assert(memcmp(invitation, &original, sizeof(original)) == 0);
}

static void invitation_round_trip(void) {
    FeedInvitation invitation;
    assert(create_feed_invitation(&invitation, &alice, &bob.pub, &source_feed, &alice_tx) == 0);
    uint8_t wire[FEED_INVITATION_SIZE + 1];
    wire[FEED_INVITATION_SIZE] = 0xa5;
    assert(marshal_feed_invitation(wire, &invitation) == 0);
    assert(FEED_INVITATION_SIZE == 215 && wire[215] == 0xa5);

    // Independently specify the wire offsets; native struct layout is never sent.
    uint8_t expected[215] = {0, 1, 0, 8};
    memcpy(expected + 4, alice.pub.b, 32);
    memcpy(expected + 36, bob.pub.b, 32);
    memcpy(expected + 68, invitation.nonce.b, 8);
    memcpy(expected + 76, invitation.data, 75);
    memcpy(expected + 151, invitation.signature.b, 64);
    assert(memcmp(wire, expected, sizeof(expected)) == 0);

    Hasher hasher = new_hasher();
    hash_update(&hasher, domain, sizeof(domain) - 1);
    hash_update(&hasher, wire, 151); // Everything through encrypted data, excluding signature.
    HashT expected_hash = hash_finalize(&hasher);
    HashT hash = hash_feed_invitation(&invitation);
    assert(hash_is_equal(&hash, &expected_hash));
    assert(valid_signature(&alice.pub, &invitation.signature, &hash));

    // Inspect the body with the existing generic decryptor and independently assembled AD.
    uint8_t encrypted[75], ad[sizeof(domain) - 1 + 76];
    memcpy(encrypted, wire + 76, sizeof(encrypted));
    memcpy(ad, domain, sizeof(domain) - 1);
    memcpy(ad + sizeof(domain) - 1, wire, 76);
    CryptCtx crypto = {0};
    Buffer body = {encrypted + 24, 51, 51};
    assert(crypt_init_decrypt(&crypto, encrypted, &bob_rx) == 0);
    assert(decrypt(&crypto, &body, ad, sizeof(ad), true) == 0);
    assert(body.size == 34 && body.b[0] == 0 && body.b[1] == 1);
    assert(memcmp(body.b + 2, source_feed.b, HASH_SIZE) == 0);
    sodium_memzero(encrypted, sizeof(encrypted));

    FeedInvitation received;
    assert(parse_feed_invitation(&received, wire, FEED_INVITATION_SIZE) == 0);
    memset(wire, 0, sizeof(wire)); // The parsed record owns all its bytes.
    HashT decoded;
    assert(open_feed_invitation(&decoded, &received, &alice.pub, &bob.pub, &bob_rx) == 0);
    assert(hash_is_equal(&decoded, &source_feed));
    assert(memcmp(&received, &invitation, sizeof(received)) == 0);

    FeedInvitation another;
    assert(create_feed_invitation(&another, &alice, &bob.pub, &source_feed, &alice_tx) == 0);
    HashT fresh = hash_feed_invitation(&another);
    assert(!hash_is_equal(&hash, &fresh));
}

static void tampered_invitations(void) {
    FeedInvitation invitation;
    assert(create_feed_invitation(&invitation, &alice, &bob.pub, &source_feed, &alice_tx) == 0);
    uint8_t wire[FEED_INVITATION_SIZE + 1];
    assert(marshal_feed_invitation(wire, &invitation) == 0);

    FeedInvitation parsed = invitation;
    for (size_t size = 0; size < FEED_INVITATION_SIZE; size++) {
        assert(parse_feed_invitation(&parsed, wire, size) == -1);
        assert(memcmp(&parsed, &invitation, sizeof(parsed)) == 0);
    }
    assert(parse_feed_invitation(&parsed, wire, sizeof(wire)) == -1);

    // Every public field, encrypted byte, and signature byte is covered by verification.
    for (size_t i = 0; i < FEED_INVITATION_SIZE; i++) {
        wire[i] ^= 1;
        if (i < 4) {
            assert(parse_feed_invitation(&parsed, wire, FEED_INVITATION_SIZE) == -1);
            assert(memcmp(&parsed, &invitation, sizeof(parsed)) == 0);
        } else {
            assert(parse_feed_invitation(&parsed, wire, FEED_INVITATION_SIZE) == 0);
            reject_invitation(&parsed, &alice.pub, &bob.pub, &bob_rx);
            parsed = invitation;
        }
        wire[i] ^= 1;
    }

    Key wrong = {{7}};
    reject_invitation(&invitation, &alice.pub, &bob.pub, &wrong);
    reject_invitation(&invitation, &bob.pub, &bob.pub, &bob_rx);
    reject_invitation(&invitation, &alice.pub, &alice.pub, &bob_rx);
    HashT hash = hash_feed_invitation(&invitation);
    invitation.signature.b[0] ^= 1;
    HashT changed = hash_feed_invitation(&invitation);
    assert(hash_is_equal(&hash, &changed)); // The signature is excluded from the invitation identity.
    reject_invitation(&invitation, &alice.pub, &bob.pub, &bob_rx);
}

static void associated_data_binding(void) {
    FeedInvitation invitation;
    assert(create_feed_invitation(&invitation, &alice, &bob.pub, &source_feed, &alice_tx) == 0);
    KeyPair carol;
    assert(new_keypair(&carol) == 0);

    for (int field = 0; field < 3; field++) {
        FeedInvitation changed = invitation;
        const KeyPair* sender = &alice;
        const Key* recipient = &bob.pub;
        if (field == 0) {
            changed.nonce.b[0] ^= 1;
        } else if (field == 1) {
            changed.recipient = carol.pub;
            recipient = &carol.pub;
        } else {
            changed.sender = carol.pub;
            sender = &carol;
        }
        // Even a newly valid signature cannot move old ciphertext to different public fields.
        HashT hash = hash_feed_invitation(&changed);
        assert(sign_hash(&sender->priv, &changed.signature, &hash) == 0);
        assert(valid_signature(&sender->pub, &changed.signature, &hash));
        reject_invitation(&changed, &sender->pub, recipient, &bob_rx);
    }
    sodium_memzero(&carol, sizeof(carol));
}

static void malformed_private_body(void) {
    for (int failure = 0; failure < 4; failure++) {
        FeedInvitation invitation = {.sender = alice.pub, .recipient = bob.pub, .nonce = {{1}}};
        uint8_t wire[FEED_INVITATION_SIZE], ad[sizeof(domain) - 1 + 76];
        assert(marshal_feed_invitation(wire, &invitation) == 0);
        memcpy(ad, domain, sizeof(domain) - 1);
        memcpy(ad + sizeof(domain) - 1, wire, 76);

        CryptCtx crypto = {0};
        assert(crypt_init_encrypt(&crypto, invitation.data, &alice_tx) == 0);
        Buffer body = {invitation.data + 24, 51, 34};
        body.b[0] = failure == 2 ? 1 : 0;
        body.b[1] = failure == 0 ? 0 : failure == 1 ? 2 : 1;
        memcpy(body.b + 2, source_feed.b, HASH_SIZE);
        assert(encrypt(&crypto, &body, ad, sizeof(ad), failure != 3) == 0);
        crypt_clear(&crypto);
        HashT hash = hash_feed_invitation(&invitation);
        assert(sign_hash(&alice.priv, &invitation.signature, &hash) == 0);
        assert(valid_signature(&alice.pub, &invitation.signature, &hash));
        reject_invitation(&invitation, &alice.pub, &bob.pub, &bob_rx);
    }

    FeedInvitation unchanged;
    memset(&unchanged, 0xa5, sizeof(unchanged));
    FeedInvitation before = unchanged;
    assert(create_feed_invitation(&unchanged, &alice, &bob.pub, &source_feed, NULL) == -1);
    assert(memcmp(&unchanged, &before, sizeof(before)) == 0);
}

static void reject_reply(
    const Perm* permission, const FeedInvitation* original, const HashT* source, const Key* key
) {
    HashT output = {{0xa5}}, before = output;
    Perm unchanged = *permission;
    assert(open_feed_invitation_reply(&output, permission, original, source, key) == -1);
    assert(hash_is_equal(&output, &before));
    assert(memcmp(permission, &unchanged, sizeof(unchanged)) == 0);
}

static void invitation_reply(void) {
    FeedInvitation invitation;
    assert(create_feed_invitation(&invitation, &alice, &bob.pub, &source_feed, &alice_tx) == 0);
    HashT destination = {{0x99}};
    Perm permission;
    assert(create_feed_invitation_reply(&permission, &invitation, &bob, &alice.pub,
                                        &destination, &bob_rx, &bob_tx) == 0);
    assert(permission.kind == PERMISSION_FEED);
    assert(memcmp(permission.giver.b, bob.pub.b, KEY_SIZE) == 0);
    assert(memcmp(permission.recipient.b, alice.pub.b, KEY_SIZE) == 0);
    HashT hash = hash_perm(&permission);
    assert(valid_signature(&bob.pub, &permission.signature, &hash));

    PermissionBody body;
    assert(decrypt_permission_body(&body, &permission, &alice_rx) == 0);
    HashT invitation_hash = hash_feed_invitation(&invitation);
    assert(hash_is_equal(&body.source_feed_id, &source_feed));
    assert(hash_is_equal(&body.destination_feed_id, &destination));
    assert(hash_is_equal(&body.invitation_hash, &invitation_hash));
    sodium_memzero(&body, sizeof(body));

    // A reply carries the unchanged invitation followed by an ordinary canonical FEED permission.
    uint8_t wire[FEED_INVITATION_SIZE + FEED_PERMISSION_SIZE];
    assert(marshal_feed_invitation(wire, &invitation) == 0);
    assert(marshal_perm(wire + FEED_INVITATION_SIZE, &permission) == FEED_PERMISSION_SIZE);
    FeedInvitation returned;
    Perm received;
    assert(parse_feed_invitation(&returned, wire, FEED_INVITATION_SIZE) == 0);
    assert(memcmp(&returned, &invitation, sizeof(returned)) == 0);
    assert(unmarshal_perm(wire + FEED_INVITATION_SIZE, FEED_PERMISSION_SIZE, &received) ==
           FEED_PERMISSION_SIZE);
    memset(wire, 0, sizeof(wire));
    HashT decoded;
    // Use our original pending record for validation, not the returned copy.
    assert(open_feed_invitation_reply(&decoded, &received, &invitation, &source_feed, &alice_rx) == 0);
    assert(hash_is_equal(&decoded, &destination));

    Perm another;
    assert(create_feed_invitation_reply(&another, &invitation, &bob, &alice.pub,
                                        &destination, &bob_rx, &bob_tx) == 0);
    HashT fresh = hash_perm(&another);
    assert(!hash_is_equal(&hash, &fresh)); // Exchange retries must retain the original permission.

    for (int field = 0; field < 7; field++) {
        Perm changed = received;
        if (field == 0) {
            changed.kind = PERMISSION_CONTACT;
        } else if (field == 1) {
            changed.giver = alice.pub;
        } else if (field == 2) {
            changed.recipient = bob.pub;
        } else if (field == 3) {
            changed.nonce.b[0] ^= 1;
        } else if (field == 4) {
            changed.data[0] ^= 1;
        } else if (field == 5) {
            changed.data[PERM_DATA_SIZE - 1] ^= 1;
        } else {
            changed.signature.b[0] ^= 1;
        }
        reject_reply(&changed, &invitation, &source_feed, &alice_rx);
    }

    Key wrong_key = {{7}};
    HashT wrong_source = {{7}};
    reject_reply(&received, &invitation, &source_feed, &wrong_key);
    reject_reply(&received, &invitation, &wrong_source, &alice_rx);
    FeedInvitation other;
    assert(create_feed_invitation(&other, &alice, &bob.pub, &source_feed, &alice_tx) == 0);
    reject_reply(&received, &other, &source_feed, &alice_rx);

    for (int field = 0; field < 3; field++) {
        assert(decrypt_permission_body(&body, &received, &alice_rx) == 0);
        if (field == 0) {
            body.source_feed_id = wrong_source;
        } else if (field == 1) {
            body.invitation_hash.b[0] ^= 1;
        } else {
            body.destination_feed_id = wrong_source;
        }
        Perm changed = received;
        assert(encrypt_permission_body(&changed, &body, &bob_tx) == 0);
        HashT changed_hash = hash_perm(&changed);
        assert(sign_hash(&bob.priv, &changed.signature, &changed_hash) == 0);
        assert(valid_signature(&bob.pub, &changed.signature, &changed_hash));
        if (field < 2) {
            reject_reply(&changed, &invitation, &source_feed, &alice_rx);
        } else {
            // Bob chooses the destination; it is not required to equal Alice's source feed.
            assert(open_feed_invitation_reply(&decoded, &changed,
                                               &invitation, &source_feed, &alice_rx) == 0);
            assert(hash_is_equal(&decoded, &wrong_source));
        }
    }
    sodium_memzero(&body, sizeof(body));
}

static void rejected_reply_creation(void) {
    FeedInvitation invitation;
    assert(create_feed_invitation(&invitation, &alice, &bob.pub, &source_feed, &alice_tx) == 0);
    const HashT destination = {{0x99}};
    const Key wrong_key = {{7}};
    Perm output;
    memset(&output, 0xa5, sizeof(output));
    Perm before = output;
    for (int failure = 0; failure < 4; failure++) {
        FeedInvitation changed = invitation;
        if (failure == 0) {
            changed.signature.b[0] ^= 1;
        }
        assert(create_feed_invitation_reply(&output, &changed,
            failure == 1 ? &alice : &bob, failure == 2 ? &bob.pub : &alice.pub,
            &destination, failure == 3 ? &wrong_key : &bob_rx, &bob_tx) == -1);
        assert(memcmp(&output, &before, sizeof(output)) == 0);
    }
}

int main(void) {
    assert(new_keypair(&alice) == 0 && new_keypair(&bob) == 0);
    assert(auth_session_keys(&alice_rx, &alice_tx, &alice, &bob.pub, false) == 0);
    assert(auth_session_keys(&bob_rx, &bob_tx, &bob, &alice.pub, true) == 0);
    assert(memcmp(alice_tx.b, bob_rx.b, KEY_SIZE) == 0);
    invitation_round_trip();
    tampered_invitations();
    associated_data_binding();
    malformed_private_body();
    invitation_reply();
    rejected_reply_creation();
    sodium_memzero(&alice, sizeof(alice));
    sodium_memzero(&bob, sizeof(bob));
    sodium_memzero(&alice_rx, sizeof(alice_rx));
    sodium_memzero(&alice_tx, sizeof(alice_tx));
    sodium_memzero(&bob_rx, sizeof(bob_rx));
    sodium_memzero(&bob_tx, sizeof(bob_tx));
    return 0;
}
