/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#pragma once

#include "sz_common/codec.h"

// Version:u16 + two hashes, encrypted with a 24-byte header and 17-byte final tag.
#define FEED_INVITATION_DATA_SIZE 107
#define FEED_INVITATION_SIZE (4 + 2 * KEY_SIZE + NONCE_SIZE + 8 + FEED_INVITATION_DATA_SIZE + SIGNATURE_SIZE)

typedef enum FeedInvitationResult {
    FEED_INVITATION_ERROR = -1,
    FEED_INVITATION_OK = 0,
    FEED_INVITATION_DENIED = 1,
} FeedInvitationResult;

typedef struct FeedInvitationBody {
    HashT source_feed_id;
    HashT contact_hash; // CONTACT permission the invitation sender issued to this recipient.
} FeedInvitationBody;

typedef struct FeedInvitation {
    Key sender;
    Key recipient;
    Nonce nonce;
    uint64_t expires_at; // UTC seconds; public, signed, and authenticated with the encrypted body.
    uint8_t data[FEED_INVITATION_DATA_SIZE];
    Signature signature;
} FeedInvitation;

// Wire: version:u16=1, kind:u16=8, sender:32, recipient:32, nonce:8,
// expires_at:u64 big-endian, data:107, signature:64. Total:255 bytes.
// Marshal needs FEED_INVITATION_SIZE bytes; parsing requires exactly that many bytes.
// Codecs copy without verification/decryption, returning 0 or -1. A node can read expiry without a key.
int marshal_feed_invitation(uint8_t out[FEED_INVITATION_SIZE], const FeedInvitation* invitation);
int parse_feed_invitation(FeedInvitation* out, const uint8_t* bytes, size_t size);

// Hash "sz/feed-invitation" (no NUL), the canonical public prefix, and data, excluding signature.
// The sender signs this identity; FEED permission replies retain it in PermissionBody.invitation_hash.
HashT hash_feed_invitation(const FeedInvitation* invitation);

// Caller chooses expiry and supplies the current contact binding and shared peer key.
// Generates a fresh outer nonce and encryption header, encrypts the body, and signs the record.
FeedInvitationResult create_feed_invitation(
    FeedInvitation* out, const KeyPair* sender, const Key* recipient,
    const FeedInvitationBody* body, uint64_t expires_at, const Key* shared_key
);

// Deny at now >= expires_at, with no grace period. now is caller-supplied UTC seconds.
// Check expected identities and signature before decrypting. Outputs remain unchanged on any rejection.
// Contact/feed existence and current relationship checks belong to the calling operation.
FeedInvitationResult open_feed_invitation(
    FeedInvitationBody* body, const FeedInvitation* invitation,
    const Key* expected_sender, const Key* expected_recipient, uint64_t now, const Key* shared_key
);

// Bob opens Alice's unexpired invitation, then gives Alice a signed FEED permission.
// invitation_key receives the invitation; reply_key encrypts the permission in the other direction.
// contact_hash is the hash of Alice's current CONTACT permission to Bob; deny a stale relationship.
// Bob selects destination_feed_id; the body binds source, destination, and invitation hash.
// Register the permission hash before sending the unchanged invitation followed by this permission.
FeedInvitationResult create_feed_invitation_reply(
    Perm* out, const FeedInvitation* invitation, const KeyPair* receiver,
    const Key* expected_sender, const HashT* contact_hash,
    const HashT* destination_feed_id, uint64_t now,
    const Key* invitation_key, const Key* reply_key
);

// Alice reopens the returned invitation using her own public key and original transmit key.
// No saved invitation is needed: her signature authenticates it. Return its authenticated private
// fields and Bob's destination only after verifying his permission and its source/hash binding.
// The caller must compare the returned fields with the current source feed/contact before saving.
// reply_key receives Bob's permission. Repeated replies and distinct permissions are allowed here.
FeedInvitationResult open_feed_invitation_reply(
    HashT* destination_feed_id, const Perm* permission, const FeedInvitation* invitation,
    const Key* sender, FeedInvitationBody* invitation_body, uint64_t now,
    const Key* invitation_key, const Key* reply_key
);

// Helpers allocate nothing, retain no pointers, and leave outputs unchanged unless successful.
// DENIED means expiry or a stale contact binding; ERROR means invalid input, signature, or ciphertext.
// No pending registry, acceptance receipts, individual cancellation, or storage operations.
// Callers recheck expiry before acceptance writes. Already stored permissions do not inherit its expiry.
// Inputs must not overlap outputs.
