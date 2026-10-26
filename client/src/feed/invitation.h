/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#pragma once

#include "sz_common/codec.h"

// Version:u16 + source feed:32, encrypted with a 24-byte header and 17-byte final tag.
#define FEED_INVITATION_DATA_SIZE 75
#define FEED_INVITATION_SIZE (4 + 2 * KEY_SIZE + NONCE_SIZE + FEED_INVITATION_DATA_SIZE + SIGNATURE_SIZE)

typedef struct FeedInvitation {
    Key sender;
    Key recipient;
    Nonce nonce;
    uint8_t data[FEED_INVITATION_DATA_SIZE];
    Signature signature;
} FeedInvitation;

// Wire: version:u16=1, kind:u16=8, sender:32, recipient:32, nonce:8, data:75, signature:64.
// Marshal needs FEED_INVITATION_SIZE bytes; parsing requires exactly that many bytes.
// These private codecs copy bytes without verifying signatures or decrypting the body.
int marshal_feed_invitation(uint8_t out[FEED_INVITATION_SIZE], const FeedInvitation* invitation);
int parse_feed_invitation(FeedInvitation* out, const uint8_t* bytes, size_t size);

// Hash "sz/feed-invitation" (no NUL), the canonical public prefix, and encrypted data, excluding signature.
// This is the identity signed by the sender and retained in PermissionBody.invitation_hash.
HashT hash_feed_invitation(const FeedInvitation* invitation);

// Encrypt the source feed ID with the supplied shared peer key, then sign with sender's identity.
// Generates a fresh outer nonce and encryption header. No expiry or destination feed is selected here.
int create_feed_invitation(
    FeedInvitation* out, const KeyPair* sender, const Key* recipient,
    const HashT* source_feed_id, const Key* shared_key
);

// Check both expected identities and the signature before authenticating/decrypting the source feed ID.
// Use the matching receive key if callers use directional peer keys.
// Contact admission, pending/canceled state, reply matching, and replay handling remain with operations.
int open_feed_invitation(
    HashT* source_feed_id, const FeedInvitation* invitation,
    const Key* expected_sender, const Key* expected_recipient, const Key* shared_key
);

// Bob verifies/opens Alice's invitation, then signs a FEED permission with giver=Bob, holder=Alice.
// invitation_key receives Alice's invitation; reply_key encrypts Bob's permission in the other direction.
// The private permission body binds source, chosen destination, and the original invitation hash.
// Creation is fresh each time: retries must retain the created permission.
// Register its hash with Bob's node before returning the original invitation followed by this permission.
int create_feed_invitation_reply(
    Perm* out, const FeedInvitation* invitation, const KeyPair* receiver,
    const Key* expected_sender, const HashT* destination_feed_id,
    const Key* invitation_key, const Key* reply_key
);

// Alice verifies Bob's permission, decrypts it, and matches its source and invitation hash.
// original must be Alice's trusted, locally retained invitation, not the peer's untrusted returned copy.
// expected_source_feed_id identifies her still-existing source feed; reply_key receives Bob's reply.
// Only then return Bob's selected destination. Pending membership and duplicate acceptance are separate.
int open_feed_invitation_reply(
    HashT* destination_feed_id, const Perm* permission, const FeedInvitation* original,
    const HashT* expected_source_feed_id, const Key* reply_key
);

// All helpers use caller storage, allocate nothing, and retain no input pointers.
// Except hash_feed_invitation, return 0 on success or -1 on error; outputs remain unchanged on error.
// Inputs must not overlap outputs.
