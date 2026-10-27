/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "sz_common/invitation.h"
#include "sz_common/hash.h"

void marshal_feed_invitation_prefix(uint8_t* out, const FeedInvitation* invitation) {
    const uint8_t header[4] = {0, 1, 0, 8}; // Big-endian version 1, kind 8.
    memcpy(out, header, sizeof(header));
    memcpy(out + 4, invitation->sender.b, KEY_SIZE);
    memcpy(out + 36, invitation->recipient.b, KEY_SIZE);
    memcpy(out + 68, invitation->nonce.b, NONCE_SIZE);

    // Public expiry is included in both the signature hash and encryption's additional data.
    for (size_t i = 0; i < 8; i++) {
        out[83 - i] = (uint8_t)(invitation->expires_at >> (8 * i));
    }
}

int marshal_feed_invitation(uint8_t out[FEED_INVITATION_SIZE], const FeedInvitation* invitation) {
    if (!out || !invitation) {
        return -1;
    }

    marshal_feed_invitation_prefix(out, invitation);
    memcpy(out + FEED_INVITATION_PREFIX_SIZE, invitation->data, FEED_INVITATION_DATA_SIZE);
    memcpy(out + FEED_INVITATION_PREFIX_SIZE + FEED_INVITATION_DATA_SIZE,
           invitation->signature.b, SIGNATURE_SIZE);
    return 0;
}

int parse_feed_invitation(FeedInvitation* out, const uint8_t* bytes, size_t size) {
    if (!out || !bytes || size != FEED_INVITATION_SIZE ||
        bytes[0] != 0 || bytes[1] != 1 || bytes[2] != 0 || bytes[3] != 8) {
        return -1;
    }

    FeedInvitation invitation = {0};
    memcpy(invitation.sender.b, bytes + 4, KEY_SIZE);
    memcpy(invitation.recipient.b, bytes + 36, KEY_SIZE);
    memcpy(invitation.nonce.b, bytes + 68, NONCE_SIZE);
    for (size_t i = 76; i < 84; i++) {
        invitation.expires_at = (invitation.expires_at << 8) | bytes[i];
    }
    memcpy(invitation.data, bytes + FEED_INVITATION_PREFIX_SIZE, FEED_INVITATION_DATA_SIZE);
    memcpy(invitation.signature.b, bytes + FEED_INVITATION_PREFIX_SIZE + FEED_INVITATION_DATA_SIZE,
           SIGNATURE_SIZE);
    *out = invitation;
    return 0;
}

HashT hash_feed_invitation(const FeedInvitation* invitation) {
    static const uint8_t domain[] = "sz/feed-invitation";
    uint8_t prefix[FEED_INVITATION_PREFIX_SIZE];
    marshal_feed_invitation_prefix(prefix, invitation);
    Hasher hasher = new_hasher();
    hash_update(&hasher, domain, sizeof(domain) - 1);
    hash_update(&hasher, prefix, sizeof(prefix));
    hash_update(&hasher, invitation->data, FEED_INVITATION_DATA_SIZE);
    return hash_finalize(&hasher);
}
