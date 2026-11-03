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
static const FeedInvitationBody expected_body = {.source_feed_id = {{0x42}}, .contact_hash = {{0x33}}};
static const uint64_t expiry = UINT64_C(0x0102030405060708);
static const uint64_t now = 100;
static const HashT issued_contact_hash = {{0x55}};
static KeyPair alice, bob;
static Key alice_rx, alice_tx, bob_rx, bob_tx;

static void same_invitation(const FeedInvitation* left, const FeedInvitation* right) {
    uint8_t a[FEED_INVITATION_SIZE], b[FEED_INVITATION_SIZE];
    assert(marshal_feed_invitation(a, left) == 0 && marshal_feed_invitation(b, right) == 0);
    assert(memcmp(a, b, sizeof(a)) == 0); // Compare canonical fields, never native struct padding.
}

static void reject_invitation(
    const FeedInvitation* invitation, const Key* sender, const Key* recipient, const Key* key
) {
    FeedInvitationBody body;
    memset(&body, 0xa5, sizeof(body));
    FeedInvitationBody before = body;
    FeedInvitation original = *invitation;
    assert(open_feed_invitation(&body, invitation, sender, recipient, now, key) == FEED_INVITATION_ERROR);
    assert(memcmp(&body, &before, sizeof(body)) == 0);
    same_invitation(invitation, &original);
}

static void invitation_round_trip(void) {
    FeedInvitation invitation;
    assert(create_feed_invitation(&invitation, &alice, &bob.pub,
        &expected_body, expiry, &alice_tx) == FEED_INVITATION_OK);
    uint8_t wire[FEED_INVITATION_SIZE + 1];
    wire[FEED_INVITATION_SIZE] = 0xa5;
    assert(marshal_feed_invitation(wire, &invitation) == 0);
    assert(FEED_INVITATION_SIZE == 255 && wire[255] == 0xa5);

    // Expiry is independently readable without a key. Private metadata follows the 84-byte prefix.
    uint8_t expected[255] = {0, 1, 0, 8};
    memcpy(expected + 4, alice.pub.b, 32);
    memcpy(expected + 36, bob.pub.b, 32);
    memcpy(expected + 68, invitation.nonce.b, 8);
    const uint8_t deadline[8] = {1, 2, 3, 4, 5, 6, 7, 8};
    memcpy(expected + 76, deadline, sizeof(deadline));
    memcpy(expected + 84, invitation.data, 107);
    memcpy(expected + 191, invitation.signature.b, 64);
    assert(memcmp(wire, expected, sizeof(expected)) == 0);

    Hasher hasher = new_hasher();
    hash_update(&hasher, domain, sizeof(domain) - 1);
    hash_update(&hasher, wire, 191); // Includes expiry and ciphertext, excludes signature.
    HashT expected_hash = hash_finalize(&hasher);
    HashT hash = hash_feed_invitation(&invitation);
    assert(hash_is_equal(&hash, &expected_hash));
    assert(valid_signature(&alice.pub, &invitation.signature, &hash));

    uint8_t encrypted[107], ad[sizeof(domain) - 1 + 84];
    memcpy(encrypted, wire + 84, sizeof(encrypted));
    memcpy(ad, domain, sizeof(domain) - 1);
    memcpy(ad + sizeof(domain) - 1, wire, 84);
    CryptCtx crypto = {0};
    Buffer body = {encrypted + 24, 83, 83};
    assert(crypt_init_decrypt(&crypto, encrypted, &bob_rx) == 0);
    assert(decrypt(&crypto, &body, ad, sizeof(ad), true) == 0);
    assert(body.size == 66 && body.b[0] == 0 && body.b[1] == 1);
    assert(memcmp(body.b + 2, expected_body.source_feed_id.b, HASH_SIZE) == 0);
    assert(memcmp(body.b + 34, expected_body.contact_hash.b, HASH_SIZE) == 0);
    sodium_memzero(encrypted, sizeof(encrypted));

    FeedInvitation received;
    assert(parse_feed_invitation(&received, wire, FEED_INVITATION_SIZE) == 0);
    assert(received.expires_at == expiry);
    memset(wire, 0, sizeof(wire));
    FeedInvitationBody decoded;
    assert(open_feed_invitation(&decoded, &received, &alice.pub,
        &bob.pub, now, &bob_rx) == FEED_INVITATION_OK);
    assert(memcmp(&decoded, &expected_body, sizeof(decoded)) == 0);
    same_invitation(&received, &invitation);

    FeedInvitation another;
    assert(create_feed_invitation(&another, &alice, &bob.pub,
        &expected_body, expiry, &alice_tx) == FEED_INVITATION_OK);
    HashT fresh = hash_feed_invitation(&another);
    assert(!hash_is_equal(&hash, &fresh));
}

static void tampered_invitations(void) {
    FeedInvitation invitation;
    assert(create_feed_invitation(&invitation, &alice, &bob.pub,
        &expected_body, expiry, &alice_tx) == FEED_INVITATION_OK);
    uint8_t wire[FEED_INVITATION_SIZE + 1];
    assert(marshal_feed_invitation(wire, &invitation) == 0);
    FeedInvitation parsed = invitation;

    for (size_t size = 0; size < FEED_INVITATION_SIZE; size++) {
        assert(parse_feed_invitation(&parsed, wire, size) == -1);
        same_invitation(&parsed, &invitation);
    }
    assert(parse_feed_invitation(&parsed, wire, sizeof(wire)) == -1);
    for (size_t i = 0; i < FEED_INVITATION_SIZE; i++) {
        wire[i] ^= 1;
        if (i < 4) {
            assert(parse_feed_invitation(&parsed, wire, FEED_INVITATION_SIZE) == -1);
            same_invitation(&parsed, &invitation);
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

    KeyPair carol;
    assert(new_keypair(&carol) == 0);
    for (int field = 0; field < 4; field++) {
        FeedInvitation changed = invitation;
        const KeyPair* sender = &alice;
        const Key* recipient = &bob.pub;
        if (field == 0) {
            changed.nonce.b[0] ^= 1;
        } else if (field == 1) {
            changed.recipient = carol.pub;
            recipient = &carol.pub;
        } else if (field == 2) {
            changed.sender = carol.pub;
            sender = &carol;
        } else {
            changed.expires_at++;
        }
        // A new valid signature alone cannot relabel old ciphertext or extend its authenticated expiry.
        HashT hash = hash_feed_invitation(&changed);
        assert(sign_hash(&sender->priv, &changed.signature, &hash) == 0);
        assert(valid_signature(&sender->pub, &changed.signature, &hash));
        reject_invitation(&changed, &sender->pub, recipient, &bob_rx);
    }
    sodium_memzero(&carol, sizeof(carol));
}

static void malformed_private_body(void) {
    for (int failure = 0; failure < 4; failure++) {
        FeedInvitation invitation = {.sender = alice.pub, .recipient = bob.pub,
            .nonce = {{1}}, .expires_at = expiry};
        uint8_t wire[FEED_INVITATION_SIZE], ad[sizeof(domain) - 1 + 84];
        assert(marshal_feed_invitation(wire, &invitation) == 0);
        memcpy(ad, domain, sizeof(domain) - 1);
        memcpy(ad + sizeof(domain) - 1, wire, 84);
        CryptCtx crypto = {0};
        assert(crypt_init_encrypt(&crypto, invitation.data, &alice_tx) == 0);
        Buffer body = {invitation.data + 24, 83, 66};
        body.b[0] = failure == 2 ? 1 : 0;
        body.b[1] = failure == 0 ? 0 : failure == 1 ? 2 : 1;
        memcpy(body.b + 2, &expected_body, sizeof(expected_body));
        assert(encrypt(&crypto, &body, ad, sizeof(ad), failure != 3) == 0);
        crypt_clear(&crypto);
        HashT hash = hash_feed_invitation(&invitation);
        assert(sign_hash(&alice.priv, &invitation.signature, &hash) == 0);
        reject_invitation(&invitation, &alice.pub, &bob.pub, &bob_rx);
    }
}

static void reject_reply(
    const Perm* permission, const FeedInvitation* invitation,
    const Key* key, FeedInvitationResult result
) {
    HashT output = {{0xa5}}, before = output;
    FeedInvitationBody opened;
    memset(&opened, 0xa5, sizeof(opened));
    FeedInvitationBody body_before = opened;
    assert(open_feed_invitation_reply(&output, permission, invitation,
        &alice.pub, &opened, now, &alice_tx, key) == result);
    assert(hash_is_equal(&output, &before));
    assert(memcmp(&opened, &body_before, sizeof(opened)) == 0);
}

static void invitation_reply(void) {
    FeedInvitation invitation;
    assert(create_feed_invitation(&invitation, &alice, &bob.pub,
        &expected_body, expiry, &alice_tx) == FEED_INVITATION_OK);
    HashT destination = {{0x99}};
    Perm permission;
    assert(create_feed_invitation_reply(&permission, &invitation, &bob, &alice.pub,
        &expected_body.contact_hash, &issued_contact_hash, &destination, now,
        &bob_rx, &bob_tx) == FEED_INVITATION_OK);

    assert(hash_is_equal(&permission.contact_hash, &issued_contact_hash));
    uint8_t wire[FEED_INVITATION_SIZE + FEED_PERMISSION_SIZE];
    assert(marshal_feed_invitation(wire, &invitation) == 0);
    assert(marshal_perm(wire + FEED_INVITATION_SIZE, &permission) == FEED_PERMISSION_SIZE);
    FeedInvitation returned;
    Perm received;
    assert(parse_feed_invitation(&returned, wire, FEED_INVITATION_SIZE) == 0);
    assert(unmarshal_perm(wire + FEED_INVITATION_SIZE, FEED_PERMISSION_SIZE, &received) ==
           FEED_PERMISSION_SIZE);
    memset(wire, 0, sizeof(wire));
    sodium_memzero(&invitation, sizeof(invitation)); // Alice has no saved invitation to consult.
    HashT decoded;
    FeedInvitationBody opened;
    for (size_t repeat = 0; repeat < 2; repeat++) {
        assert(open_feed_invitation_reply(&decoded, &received, &returned, &alice.pub,
            &opened, now, &alice_tx, &alice_rx) == FEED_INVITATION_OK);
        assert(hash_is_equal(&decoded, &destination));
        assert(memcmp(&opened, &expected_body, sizeof(opened)) == 0);
    }
    Perm another;
    destination.b[0] = 0x88;
    assert(create_feed_invitation_reply(&another, &returned, &bob, &alice.pub,
        &expected_body.contact_hash, &issued_contact_hash, &destination, now,
        &bob_rx, &bob_tx) == FEED_INVITATION_OK);
    assert(open_feed_invitation_reply(&decoded, &another, &returned, &alice.pub,
        &opened, now, &alice_tx, &alice_rx) == FEED_INVITATION_OK);
    assert(hash_is_equal(&decoded, &destination)); // Distinct permissions for one invitation are allowed.

    for (int field = 0; field < 8; field++) {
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
        } else if (field == 6) {
            changed.contact_hash.b[0] ^= 1;
        } else {
            changed.signature.b[0] ^= 1;
        }
        reject_reply(&changed, &returned, &alice_rx, FEED_INVITATION_ERROR);
    }
    Key wrong_key = {{7}};
    reject_reply(&received, &returned, &wrong_key, FEED_INVITATION_ERROR);

    PermissionBody body;
    assert(decrypt_permission_body(&body, &received, &alice_rx) == 0);
    assert(hash_is_equal(&body.source_feed_id, &expected_body.source_feed_id));
    HashT invitation_hash = hash_feed_invitation(&returned);
    assert(hash_is_equal(&body.invitation_hash, &invitation_hash));
    for (int field = 0; field < 3; field++) {
        PermissionBody changed_body = body;
        FeedInvitation changed_invitation = returned;
        if (field == 0) {
            changed_body.source_feed_id.b[0] ^= 1;
        } else if (field == 1) {
            changed_body.invitation_hash.b[0] ^= 1;
        } else {
            // Bob can sign his own reply, but cannot manufacture an invitation signed by Alice.
            changed_invitation.nonce.b[0] ^= 1;
            changed_body.invitation_hash = hash_feed_invitation(&changed_invitation);
        }
        Perm changed = received;
        assert(encrypt_permission_body(&changed, &changed_body, &bob_tx) == 0);
        HashT hash = hash_perm(&changed);
        assert(sign_hash(&bob.priv, &changed.signature, &hash) == 0);
        assert(valid_signature(&bob.pub, &changed.signature, &hash));
        reject_reply(&changed, &changed_invitation, &alice_rx, FEED_INVITATION_ERROR);
    }
    sodium_memzero(&body, sizeof(body));
}

static void expiry_boundaries(void) {
    const uint64_t deadlines[] = {0, 200, UINT64_MAX};
    for (size_t i = 0; i < sizeof(deadlines) / sizeof(deadlines[0]); i++) {
        FeedInvitation invitation;
        assert(create_feed_invitation(&invitation, &alice, &bob.pub,
            &expected_body, deadlines[i], &alice_tx) == FEED_INVITATION_OK);
        FeedInvitationBody decoded;
        if (deadlines[i]) {
            assert(open_feed_invitation(&decoded, &invitation, &alice.pub,
                &bob.pub, deadlines[i] - 1, &bob_rx) == FEED_INVITATION_OK);
        }
        memset(&decoded, 0xa5, sizeof(decoded));
        FeedInvitationBody before = decoded;
        assert(open_feed_invitation(&decoded, &invitation, &alice.pub,
            &bob.pub, deadlines[i], &bob_rx) == FEED_INVITATION_DENIED);
        assert(memcmp(&decoded, &before, sizeof(decoded)) == 0);
    }

    FeedInvitation invitation;
    assert(create_feed_invitation(&invitation, &alice, &bob.pub,
        &expected_body, 200, &alice_tx) == FEED_INVITATION_OK);
    Perm permission, before;
    memset(&permission, 0xa5, sizeof(permission));
    before = permission;
    HashT destination = {{9}};
    assert(create_feed_invitation_reply(&permission, &invitation, &bob, &alice.pub,
        &expected_body.contact_hash, &issued_contact_hash, &destination, 200,
        &bob_rx, &bob_tx) == FEED_INVITATION_DENIED);
    assert(memcmp(&permission, &before, sizeof(permission)) == 0);
    assert(create_feed_invitation_reply(&permission, &invitation, &bob, &alice.pub,
        &expected_body.contact_hash, &issued_contact_hash, &destination, 199,
        &bob_rx, &bob_tx) == FEED_INVITATION_OK);
    HashT output = {{0xa5}}, unchanged = output;
    FeedInvitationBody opened = {0}, body_before = opened;
    for (uint64_t time = 200; time <= 201; time++) {
        assert(open_feed_invitation_reply(&output, &permission, &invitation, &alice.pub,
            &opened, time, &alice_tx, &alice_rx) == FEED_INVITATION_DENIED);
        assert(hash_is_equal(&output, &unchanged));
        assert(memcmp(&opened, &body_before, sizeof(opened)) == 0);
    }
}

static void rejected_reply_creation(void) {
    FeedInvitation invitation;
    assert(create_feed_invitation(&invitation, &alice, &bob.pub,
        &expected_body, expiry, &alice_tx) == FEED_INVITATION_OK);
    HashT destination = {{9}};
    Key wrong_key = {{7}};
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
            &expected_body.contact_hash, &issued_contact_hash, &destination, now,
            failure == 3 ? &wrong_key : &bob_rx, &bob_tx) == FEED_INVITATION_ERROR);
        assert(memcmp(&output, &before, sizeof(output)) == 0);
    }

    HashT stale = expected_body.contact_hash;
    stale.b[0] ^= 1;
    assert(create_feed_invitation_reply(&output, &invitation, &bob, &alice.pub,
        &stale, &issued_contact_hash, &destination, now, &bob_rx, &bob_tx) == FEED_INVITATION_DENIED);
    assert(memcmp(&output, &before, sizeof(output)) == 0);
}

int main(void) {
    assert(new_keypair(&alice) == 0 && new_keypair(&bob) == 0);
    assert(auth_session_keys(&alice_rx, &alice_tx, &alice, &bob.pub, false) == 0);
    assert(auth_session_keys(&bob_rx, &bob_tx, &bob, &alice.pub, true) == 0);
    invitation_round_trip();
    tampered_invitations();
    malformed_private_body();
    invitation_reply();
    expiry_boundaries();
    rejected_reply_creation();
    sodium_memzero(&alice, sizeof(alice));
    sodium_memzero(&bob, sizeof(bob));
    sodium_memzero(&alice_rx, sizeof(alice_rx));
    sodium_memzero(&alice_tx, sizeof(alice_tx));
    sodium_memzero(&bob_rx, sizeof(bob_rx));
    sodium_memzero(&bob_tx, sizeof(bob_tx));
    return 0;
}
