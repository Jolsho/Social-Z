/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "client.h"
#include "feed/voucher_receive.h"
#include "feed/voucher.h"
#include "feed/invitation.h"
#include "permissions/permission.h"
#include "permissions/permission_body.h"
#include "sz_client/limits.h"
#include "sz_common/crypto.h"
#include "sz_common/hash.h"
#include <assert.h>
#include <sodium.h>

static struct Client cli;
static KeyPair alice, bob, carol;
static Key alice_rx, alice_tx, bob_rx, bob_tx;
static const Key package_key = {{0x9a}};
static Contact contact;
static HashT issued[3];
static Feed feeds[2];
static FeedDirectoryEntry entries[2];

// Preparation is synchronous and must never enter the host networking API.
int request_begin(struct Client* client, ContextID id) {
    (void)client;
    (void)id;
    assert(0 && "unexpected network request");
    return CLIENT_ERR;
}

int request_write(struct Client* client, ContextID id, Buffer* buffer) {
    (void)buffer;
    return request_begin(client, id);
}

int request_end(struct Client* client, ContextID id) {
    return request_begin(client, id);
}

void request_abort(struct Client* client, ContextID id) {
    (void)request_begin(client, id);
}

static void sign_feed_and_seal_packet(VoucherSubmission* packet) {
    issued[1] = hash_perm(&packet->feed);
    assert(sign_hash(&bob.priv, &packet->feed.signature, &issued[1]) == 0);
    packet->voucher.permission_hash = issued[1];
    assert(seal_voucher(&packet->voucher, &alice, &package_key, &alice_tx) == VOUCHER_OK);
}

static VoucherSubmission setup(void) {
    feeds[0] = (Feed){.id = {{0x41}}};
    feeds[1] = (Feed){.id = {{0x42}}};
    entries[0] = (FeedDirectoryEntry){.id = feeds[0].id};
    entries[1] = (FeedDirectoryEntry){.id = feeds[1].id};
    issued[0] = (HashT){{1}};
    issued[2] = (HashT){{2}};
    contact = (Contact){.public_key = alice.pub,
        .issued_feed_permission_hashes = issued, .issued_feed_permission_count = 3};
    cli = (struct Client){.keys = bob, .logged_in = true,
        .contacts = {.contacts = &contact, .size = 1},
        .feeds = {.items = feeds, .directory = {.entries = entries, .size = 2}}};

    VoucherSubmission packet = {0};
    assert(create_contact_permission(&packet.contact, &bob, &alice.pub) == 0);
    assert(create_contact_permission(&contact.received_permission, &alice, &bob.pub) == 0);
    contact.issued_contact_permission_hash = hash_perm(&packet.contact);

    // Alice's source feed is remote. Only Bob's destination must exist locally; no page is loaded.
    FeedInvitationBody body = {.source_feed_id = {{0x11}},
        .contact_hash = hash_perm(&contact.received_permission)};
    FeedInvitation invitation;
    assert(create_feed_invitation(&invitation, &alice, &bob.pub,
                                  &body, 20, &alice_tx) == FEED_INVITATION_OK);
    assert(create_feed_invitation_reply(
        &packet.feed, &invitation, &bob, &alice.pub, &body.contact_hash,
        &contact.issued_contact_permission_hash, &feeds[1].id, 10, &bob_rx, &bob_tx
    ) == FEED_INVITATION_OK);

    packet.voucher = (Voucher){.recipient = bob.pub, .package_hash = {{0x66}},
        .package_size = 1024, .expires_at = 100};
    sign_feed_and_seal_packet(&packet);
    return packet;
}

static void expect_result(const VoucherSubmission* packet, int expected) {
    HashT destination = {{0xa5}}, previous = destination;
    uint8_t post[POST_SIZE + 1];
    memset(post, 0xa5, sizeof(post));
    VoucherSubmission original = *packet;
    static struct Client before;
    before = cli;
    Contact contact_before = contact;

    assert(voucher_prepare_post(&cli, &destination, post, packet) == expected);
    assert(post[POST_SIZE] == 0xa5);
    assert(memcmp(&cli, &before, sizeof(cli)) == 0);
    assert(memcmp(&contact, &contact_before, sizeof(contact)) == 0);
    assert(memcmp(packet, &original, sizeof(original)) == 0);
    assert(!feeds[0].size && !feeds[1].size);

    if (expected == CLIENT_OK) {
        Key originator, key;
        HashT hash, label;
        post_get_originator(post, &originator);
        post_get_package_hash(post, &hash);
        post_get_package_key(post, &key);
        post_get_package_label(post, &label);
        HashT digest = hash_voucher(&packet->voucher);
        assert(hash_is_equal(&label, &digest));
        assert(post_get_number(post) == 0);
        assert(hash_is_equal(&destination, &feeds[1].id));
        assert(memcmp(originator.b, alice.pub.b, KEY_SIZE) == 0);
        assert(hash_is_equal(&hash, &packet->voucher.package_hash));
        assert(memcmp(key.b, package_key.b, KEY_SIZE) == 0);
        sodium_memzero(&key, sizeof(key));
    } else {
        assert(hash_is_equal(&destination, &previous));
        for (size_t i = 0; i < POST_SIZE; i++) {
            assert(post[i] == 0xa5);
        }
    }
    sodium_memzero(post, sizeof(post));
    sodium_memzero(&before, sizeof(before));
}

static void packet_to_post(void) {
    VoucherSubmission packet = setup();
    uint8_t wire[VOUCHER_SUBMISSION_SIZE];
    assert(marshal_voucher_submission(wire, &packet) == sizeof(wire));
    VoucherSubmission decoded;
    assert(parse_voucher_submission(&decoded, wire, sizeof(wire)) == sizeof(wire));
    memset(wire, 0xdd, sizeof(wire));

    // The original invitation has expired, but its issued FEED permission remains valid.
    expect_result(&decoded, CLIENT_OK);
    expect_result(&decoded, CLIENT_OK); // Preparation alone neither consumes nor appends a delivery.
}

static void missing_or_stale_authorization(void) {
    for (int scenario = 0; scenario < 8; scenario++) {
        VoucherSubmission packet = setup();
        switch (scenario) {
            case 0: {
                cli.contacts.size = 0;
                break;
            }
            case 1: {
                // Re-adding the same public key uses a fresh CONTACT identity.
                Perm renewed;
                assert(create_contact_permission(&renewed, &bob, &alice.pub) == 0);
                contact.issued_contact_permission_hash = hash_perm(&renewed);
                break;
            }
            case 2: {
                // Replacing the outer CONTACT cannot revive a FEED bound to its old parent.
                assert(create_contact_permission(&packet.contact, &bob, &alice.pub) == 0);
                contact.issued_contact_permission_hash = hash_perm(&packet.contact);
                break;
            }
            case 3: {
                contact.issued_feed_permission_count = 0;
                break;
            }
            case 4: {
                issued[1].b[0] ^= 1;
                break;
            }
            case 5: {
                packet.voucher.permission_hash.b[0] ^= 1;
                break;
            }
            case 6: {
                cli.feeds.directory.size = 0;
                break;
            }
            case 7: {
                packet.feed.contact_hash.b[0] ^= 1;
                sign_feed_and_seal_packet(&packet);
                break;
            }
        }
        expect_result(&packet, CLIENT_DENIED);
    }
}

static void invalid_identities_and_crypto(void) {
    for (int scenario = 0; scenario < 15; scenario++) {
        VoucherSubmission packet = setup();
        switch (scenario) {
            case 0: {
                packet.contact.kind = PERMISSION_FEED;
                break;
            }
            case 1: {
                packet.feed.kind = PERMISSION_CONTACT;
                break;
            }
            case 2: {
                packet.contact.giver = carol.pub;
                break;
            }
            case 3: {
                packet.feed.giver = carol.pub;
                break;
            }
            case 4: {
                packet.contact.recipient = carol.pub;
                break;
            }
            case 5: {
                packet.feed.recipient = carol.pub;
                break;
            }
            case 6: {
                packet.voucher.recipient = carol.pub;
                break;
            }
            case 7: {
                packet.contact.signature.b[0] ^= 1; // Hash identity still matches the saved one.
                break;
            }
            case 8: {
                packet.feed.signature.b[0] ^= 1;
                break;
            }
            case 9: {
                packet.voucher.signature.b[0] ^= 1;
                break;
            }
            case 10: {
                packet.feed.data[0] ^= 1;
                sign_feed_and_seal_packet(&packet); // Valid signatures, invalid permission encryption.
                break;
            }
            case 11: {
                packet.voucher.encrypted_key[0] ^= 1;
                HashT hash = hash_voucher(&packet.voucher);
                assert(sign_hash(&alice.priv, &packet.voucher.signature, &hash) == 0);
                break;
            }
            case 12: {
                PermissionBody body;
                assert(decrypt_permission_body(&body, &packet.feed, &bob_tx) == 0);
                assert(encrypt_permission_body(&packet.feed, &body, &bob_rx) == 0);
                sign_feed_and_seal_packet(&packet); // Permission encrypted in the wrong key direction.
                break;
            }
            case 13: {
                assert(seal_voucher(&packet.voucher, &alice, &package_key, &alice_rx) == VOUCHER_OK);
                break;
            }
            case 14: {
                packet.voucher.sender = carol.pub;
                contact.public_key = carol.pub; // Known sender cannot use Alice's permissions.
                break;
            }
        }
        expect_result(&packet, CLIENT_ERR);
    }
}

static void expiry_size_and_inputs(void) {
    VoucherSubmission packet = setup();
    // A completed delivery remains usable after its redemption deadline.
    packet.voucher.expires_at = 1;
    assert(seal_voucher(&packet.voucher, &alice, &package_key, &alice_tx) == VOUCHER_OK);
    expect_result(&packet, CLIENT_OK);

    packet.voucher.package_size = SZ_PACKAGE_CIPHERTEXT_MAX;
    assert(seal_voucher(&packet.voucher, &alice, &package_key, &alice_tx) == VOUCHER_OK);
    expect_result(&packet, CLIENT_OK);
    packet.voucher.package_size++;
    assert(seal_voucher(&packet.voucher, &alice, &package_key, &alice_tx) == VOUCHER_OK);
    expect_result(&packet, CLIENT_DENIED);
    packet.voucher.package_size = 0;
    expect_result(&packet, CLIENT_ERR);

    packet = setup();
    cli.logged_in = false;
    expect_result(&packet, CLIENT_ERR);
    cli.logged_in = true;
    HashT destination = {{0xa5}}, previous = destination;
    uint8_t post[POST_SIZE], previous_post[POST_SIZE];
    memset(post, 0xa5, sizeof(post));
    memcpy(previous_post, post, sizeof(post));
    assert(voucher_prepare_post(NULL, &destination, post, &packet) == CLIENT_ERR);
    assert(voucher_prepare_post(&cli, NULL, post, &packet) == CLIENT_ERR);
    assert(voucher_prepare_post(&cli, &destination, NULL, &packet) == CLIENT_ERR);
    assert(voucher_prepare_post(&cli, &destination, post, NULL) == CLIENT_ERR);
    assert(hash_is_equal(&destination, &previous));
    assert(memcmp(post, previous_post, sizeof(post)) == 0);
}

int main(void) {
    assert(new_keypair(&alice) == 0 && new_keypair(&bob) == 0 && new_keypair(&carol) == 0);
    assert(auth_session_keys(&alice_rx, &alice_tx, &alice, &bob.pub, false) == 0);
    assert(auth_session_keys(&bob_rx, &bob_tx, &bob, &alice.pub, true) == 0);
    packet_to_post();
    missing_or_stale_authorization();
    invalid_identities_and_crypto();
    expiry_size_and_inputs();

    sodium_memzero(&cli, sizeof(cli));
    sodium_memzero(&alice, sizeof(alice));
    sodium_memzero(&bob, sizeof(bob));
    sodium_memzero(&carol, sizeof(carol));
    sodium_memzero(&alice_rx, sizeof(alice_rx));
    sodium_memzero(&alice_tx, sizeof(alice_tx));
    sodium_memzero(&bob_rx, sizeof(bob_rx));
    sodium_memzero(&bob_tx, sizeof(bob_tx));
    return 0;
}
