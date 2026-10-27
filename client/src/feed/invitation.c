/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "feed/invitation.h"
#include "permissions/permission_body.h"
#include "crypto/crypto.h"
#include "sz_common/crypto.h"
#include "sz_common/hash.h"
#include <sodium.h>

static const uint8_t invitation_domain[] = "sz/feed-invitation";
enum {
    INVITATION_PREFIX_SIZE = 4 + 2 * KEY_SIZE + NONCE_SIZE + 8,
    INVITATION_PLAINTEXT_SIZE = 2 + 2 * HASH_SIZE,
    INVITATION_AD_SIZE = sizeof(invitation_domain) - 1 + INVITATION_PREFIX_SIZE,
};
_Static_assert(FEED_INVITATION_DATA_SIZE ==
    CRYPT_HEADER_SIZE + INVITATION_PLAINTEXT_SIZE + CRYPT_RECORD_OVERHEAD, "Invitation body size");

static void marshal_invitation_prefix(uint8_t* out, const FeedInvitation* invitation) {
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

    marshal_invitation_prefix(out, invitation);
    memcpy(out + INVITATION_PREFIX_SIZE, invitation->data, FEED_INVITATION_DATA_SIZE);
    memcpy(out + INVITATION_PREFIX_SIZE + FEED_INVITATION_DATA_SIZE,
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
    memcpy(invitation.data, bytes + INVITATION_PREFIX_SIZE, FEED_INVITATION_DATA_SIZE);
    memcpy(invitation.signature.b, bytes + INVITATION_PREFIX_SIZE + FEED_INVITATION_DATA_SIZE,
           SIGNATURE_SIZE);
    *out = invitation;
    return 0;
}

static void build_invitation_associated_data(uint8_t* out, const FeedInvitation* invitation) {
    memcpy(out, invitation_domain, sizeof(invitation_domain) - 1);
    marshal_invitation_prefix(out + sizeof(invitation_domain) - 1, invitation);
}

HashT hash_feed_invitation(const FeedInvitation* invitation) {
    uint8_t ad[INVITATION_AD_SIZE];
    build_invitation_associated_data(ad, invitation);
    Hasher hasher = new_hasher();
    hash_update(&hasher, ad, sizeof(ad));
    hash_update(&hasher, invitation->data, FEED_INVITATION_DATA_SIZE);
    return hash_finalize(&hasher);
}

FeedInvitationResult create_feed_invitation(
    FeedInvitation* out, const KeyPair* sender, const Key* recipient,
    const FeedInvitationBody* body, uint64_t expires_at, const Key* shared_key
) {
    if (!out || !sender || !recipient || !body || !shared_key || sodium_init() < 0) {
        return FEED_INVITATION_ERROR;
    }

    FeedInvitation invitation = {.sender = sender->pub, .recipient = *recipient, .expires_at = expires_at};
    randombytes_buf(invitation.nonce.b, sizeof(invitation.nonce.b));
    uint8_t ad[INVITATION_AD_SIZE];
    build_invitation_associated_data(ad, &invitation);
    Buffer record = {invitation.data + CRYPT_HEADER_SIZE,
        FEED_INVITATION_DATA_SIZE - CRYPT_HEADER_SIZE, INVITATION_PLAINTEXT_SIZE};
    record.b[1] = 1; // Private body: version:u16=1, source:32, contact permission hash:32.
    memcpy(record.b + 2, body->source_feed_id.b, HASH_SIZE);
    memcpy(record.b + 34, body->contact_hash.b, HASH_SIZE);

    CryptCtx crypto = {0};
    FeedInvitationResult result = FEED_INVITATION_ERROR;
    if (crypt_init_encrypt(&crypto, invitation.data, shared_key) == 0 &&
        encrypt(&crypto, &record, ad, sizeof(ad), true) == 0) {
        HashT hash = hash_feed_invitation(&invitation);
        if (sign_hash(&sender->priv, &invitation.signature, &hash) == 0) {
            *out = invitation;
            result = FEED_INVITATION_OK;
        }
    }

    sodium_memzero(&invitation, sizeof(invitation));
    crypt_clear(&crypto);
    return result;
}

FeedInvitationResult open_feed_invitation(
    FeedInvitationBody* body, const FeedInvitation* invitation,
    const Key* expected_sender, const Key* expected_recipient, uint64_t now, const Key* shared_key
) {
    if (!body || !invitation || !expected_sender || !expected_recipient || !shared_key ||
        sodium_init() < 0 ||
        memcmp(invitation->sender.b, expected_sender->b, KEY_SIZE) != 0 ||
        memcmp(invitation->recipient.b, expected_recipient->b, KEY_SIZE) != 0) {
        return FEED_INVITATION_ERROR;
    }
    if (now >= invitation->expires_at) {
        return FEED_INVITATION_DENIED;
    }
    HashT hash = hash_feed_invitation(invitation);
    if (!valid_signature(expected_sender, &invitation->signature, &hash)) {
        return FEED_INVITATION_ERROR;
    }

    uint8_t encrypted[FEED_INVITATION_DATA_SIZE], ad[INVITATION_AD_SIZE];
    memcpy(encrypted, invitation->data, sizeof(encrypted));
    build_invitation_associated_data(ad, invitation);
    Buffer record = {encrypted + CRYPT_HEADER_SIZE,
        sizeof(encrypted) - CRYPT_HEADER_SIZE, sizeof(encrypted) - CRYPT_HEADER_SIZE};
    CryptCtx crypto = {0};
    FeedInvitationResult result = FEED_INVITATION_ERROR;
    if (crypt_init_decrypt(&crypto, encrypted, shared_key) == 0 &&
        decrypt(&crypto, &record, ad, sizeof(ad), true) == 0 &&
        record.b[0] == 0 && record.b[1] == 1) {
        memcpy(body->source_feed_id.b, record.b + 2, HASH_SIZE);
        memcpy(body->contact_hash.b, record.b + 34, HASH_SIZE);
        result = FEED_INVITATION_OK;
    }

    sodium_memzero(encrypted, sizeof(encrypted));
    crypt_clear(&crypto);
    return result;
}

FeedInvitationResult create_feed_invitation_reply(
    Perm* out, const FeedInvitation* invitation, const KeyPair* receiver,
    const Key* expected_sender, const HashT* contact_hash,
    const HashT* destination_feed_id, uint64_t now,
    const Key* invitation_key, const Key* reply_key
) {
    if (!out || !invitation || !receiver || !expected_sender || !contact_hash || !destination_feed_id ||
        !invitation_key || !reply_key) {
        return FEED_INVITATION_ERROR;
    }

    FeedInvitationBody opened = {0};
    PermissionBody body = {.destination_feed_id = *destination_feed_id};
    Perm permission = {.giver = receiver->pub, .recipient = *expected_sender, .kind = PERMISSION_FEED};
    FeedInvitationResult result = open_feed_invitation(
        &opened, invitation, expected_sender, &receiver->pub, now, invitation_key
    );
    if (result != FEED_INVITATION_OK) {
        goto done;
    }

    if (!hash_is_equal(&opened.contact_hash, contact_hash)) {
        result = FEED_INVITATION_DENIED;
        goto done;
    }

    // A reply uses the reverse key direction and retains the signed invitation's identity.
    body.source_feed_id = opened.source_feed_id;
    body.invitation_hash = hash_feed_invitation(invitation);
    randombytes_buf(permission.nonce.b, sizeof(permission.nonce.b));
    result = FEED_INVITATION_ERROR;
    if (encrypt_permission_body(&permission, &body, reply_key) == 0) {
        HashT hash = hash_perm(&permission);
        if (sign_hash(&receiver->priv, &permission.signature, &hash) == 0) {
            *out = permission;
            result = FEED_INVITATION_OK;
        }
    }

done:
    sodium_memzero(&opened, sizeof(opened));
    sodium_memzero(&body, sizeof(body));
    sodium_memzero(&permission, sizeof(permission));
    return result;
}

FeedInvitationResult open_feed_invitation_reply(
    HashT* destination_feed_id, const Perm* permission, const FeedInvitation* invitation,
    const Key* sender, FeedInvitationBody* invitation_body, uint64_t now,
    const Key* invitation_key, const Key* reply_key
) {
    if (!destination_feed_id || !permission || !invitation || !sender || !invitation_body ||
        !invitation_key || !reply_key || permission->kind != PERMISSION_FEED ||
        memcmp(permission->recipient.b, sender->b, KEY_SIZE) != 0) {
        return FEED_INVITATION_ERROR;
    }

    // The returned invitation is untrusted. Authenticate Alice's own signature before using it.
    FeedInvitationBody opened = {0};
    PermissionBody body = {0};
    FeedInvitationResult result = open_feed_invitation(
        &opened, invitation, sender, &permission->giver, now, invitation_key
    );
    if (result != FEED_INVITATION_OK) {
        goto done;
    }
    result = FEED_INVITATION_ERROR;
    HashT hash = hash_perm(permission);
    if (!valid_signature(&permission->giver, &permission->signature, &hash)) {
        goto done;
    }
    HashT invitation_hash = hash_feed_invitation(invitation);
    if (decrypt_permission_body(&body, permission, reply_key) == 0 &&
        hash_is_equal(&body.source_feed_id, &opened.source_feed_id) &&
        hash_is_equal(&body.invitation_hash, &invitation_hash)) {
        *destination_feed_id = body.destination_feed_id;
        *invitation_body = opened;
        result = FEED_INVITATION_OK;
    }

done:
    sodium_memzero(&opened, sizeof(opened));
    sodium_memzero(&body, sizeof(body));
    return result;
}
