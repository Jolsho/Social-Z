/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#pragma once

#include "sz_common/invitation.h"

typedef enum FeedInvitationResult {
    FEED_INVITATION_ERROR = -1,
    FEED_INVITATION_OK = 0,
    FEED_INVITATION_DENIED = 1,
} FeedInvitationResult;

typedef struct FeedInvitationBody {
    HashT source_feed_id;
    HashT contact_hash; // CONTACT permission the invitation sender issued to this recipient.
} FeedInvitationBody;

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
// received_contact_hash is Alice's CONTACT permission to Bob; deny a stale invitation binding.
// issued_contact_hash is Bob's CONTACT permission to Alice; it becomes the FEED permission's parent.
// Bob selects destination_feed_id; the body binds source, destination, and invitation hash.
// Register the permission hash before sending the unchanged invitation followed by this permission.
FeedInvitationResult create_feed_invitation_reply(
    Perm* out, const FeedInvitation* invitation, const KeyPair* receiver,
    const Key* expected_sender, const HashT* received_contact_hash, const HashT* issued_contact_hash,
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
