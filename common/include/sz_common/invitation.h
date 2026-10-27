/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#pragma once

#include "sz_common/codec.h"

#ifdef __cplusplus
extern "C" {
#endif

// Version:u16 + two hashes, encrypted with a 24-byte header and 17-byte final tag.
#define FEED_INVITATION_DATA_SIZE 107
#define FEED_INVITATION_PREFIX_SIZE (4 + 2 * KEY_SIZE + NONCE_SIZE + 8)
#define FEED_INVITATION_SIZE (FEED_INVITATION_PREFIX_SIZE + FEED_INVITATION_DATA_SIZE + SIGNATURE_SIZE)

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

// Write the canonical public prefix for wire encoding and client encryption's associated data.
// out has FEED_INVITATION_PREFIX_SIZE bytes; inputs are valid and do not overlap output.
void marshal_feed_invitation_prefix(uint8_t* out, const FeedInvitation* invitation);

#ifdef __cplusplus
}
#endif
