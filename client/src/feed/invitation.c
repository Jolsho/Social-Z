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
    INVITATION_PREFIX_SIZE = 4 + 2 * KEY_SIZE + NONCE_SIZE,
    INVITATION_PLAINTEXT_SIZE = 2 + HASH_SIZE,
    INVITATION_AD_SIZE = sizeof(invitation_domain) - 1 + INVITATION_PREFIX_SIZE,
};
_Static_assert(FEED_INVITATION_DATA_SIZE ==
    CRYPT_HEADER_SIZE + INVITATION_PLAINTEXT_SIZE + CRYPT_RECORD_OVERHEAD, "Invitation body size");

static void marshal_invitation_prefix(uint8_t* out, const FeedInvitation* invitation) {
    // Big-endian version 1 and record kind 8, followed by the identities and opaque nonce.
    const uint8_t header[4] = {0, 1, 0, 8};
    memcpy(out, header, sizeof(header));
    memcpy(out + 4, invitation->sender.b, KEY_SIZE);
    memcpy(out + 36, invitation->recipient.b, KEY_SIZE);
    memcpy(out + 68, invitation->nonce.b, NONCE_SIZE);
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

int create_feed_invitation(
    FeedInvitation* out, const KeyPair* sender, const Key* recipient,
    const HashT* source_feed_id, const Key* shared_key
) {
    if (!out || !sender || !recipient || !source_feed_id || !shared_key || sodium_init() < 0) {
        return -1;
    }

    FeedInvitation invitation = {.sender = sender->pub, .recipient = *recipient};
    randombytes_buf(invitation.nonce.b, sizeof(invitation.nonce.b));
    uint8_t ad[INVITATION_AD_SIZE];
    build_invitation_associated_data(ad, &invitation);
    Buffer body = {invitation.data + CRYPT_HEADER_SIZE,
        FEED_INVITATION_DATA_SIZE - CRYPT_HEADER_SIZE, INVITATION_PLAINTEXT_SIZE};
    body.b[1] = 1; // Private body: version:u16=1, then source feed:32.
    memcpy(body.b + 2, source_feed_id->b, HASH_SIZE);

    CryptCtx crypto = {0};
    int result = -1;
    if (crypt_init_encrypt(&crypto, invitation.data, shared_key) == 0 &&
        encrypt(&crypto, &body, ad, sizeof(ad), true) == 0) {
        HashT hash = hash_feed_invitation(&invitation);
        if (sign_hash(&sender->priv, &invitation.signature, &hash) == 0) {
            *out = invitation;
            result = 0;
        }
    }

    sodium_memzero(&invitation, sizeof(invitation));
    crypt_clear(&crypto);
    return result;
}

int open_feed_invitation(
    HashT* source_feed_id, const FeedInvitation* invitation,
    const Key* expected_sender, const Key* expected_recipient, const Key* shared_key
) {
    if (!source_feed_id || !invitation || !expected_sender || !expected_recipient || !shared_key ||
        sodium_init() < 0 ||
        memcmp(invitation->sender.b, expected_sender->b, KEY_SIZE) != 0 ||
        memcmp(invitation->recipient.b, expected_recipient->b, KEY_SIZE) != 0) {
        return -1;
    }
    HashT hash = hash_feed_invitation(invitation);
    if (!valid_signature(expected_sender, &invitation->signature, &hash)) {
        return -1;
    }

    // Decrypt a private copy; never expose failed plaintext or modify the signed invitation.
    uint8_t encrypted[FEED_INVITATION_DATA_SIZE], ad[INVITATION_AD_SIZE];
    memcpy(encrypted, invitation->data, sizeof(encrypted));
    build_invitation_associated_data(ad, invitation);
    Buffer body = {encrypted + CRYPT_HEADER_SIZE,
        sizeof(encrypted) - CRYPT_HEADER_SIZE, sizeof(encrypted) - CRYPT_HEADER_SIZE};
    CryptCtx crypto = {0};
    int result = -1;
    if (crypt_init_decrypt(&crypto, encrypted, shared_key) == 0 &&
        decrypt(&crypto, &body, ad, sizeof(ad), true) == 0 &&
        body.b[0] == 0 && body.b[1] == 1) {
        memcpy(source_feed_id->b, body.b + 2, HASH_SIZE);
        result = 0;
    }

    sodium_memzero(encrypted, sizeof(encrypted));
    crypt_clear(&crypto);
    return result;
}

int create_feed_invitation_reply(
    Perm* out, const FeedInvitation* invitation, const KeyPair* receiver,
    const Key* expected_sender, const HashT* destination_feed_id,
    const Key* invitation_key, const Key* reply_key
) {
    if (!out || !invitation || !receiver || !expected_sender || !destination_feed_id ||
        !invitation_key || !reply_key) {
        return -1;
    }

    PermissionBody body = {.destination_feed_id = *destination_feed_id};
    Perm permission = {
        .giver = receiver->pub, .recipient = *expected_sender, .kind = PERMISSION_FEED,
    };
    int result = -1;
    if (open_feed_invitation(&body.source_feed_id, invitation,
            expected_sender, &receiver->pub, invitation_key) != 0) {
        goto done;
    }

    // The reply reverses identities and key direction; its body retains the original invitation identity.
    body.invitation_hash = hash_feed_invitation(invitation);
    randombytes_buf(permission.nonce.b, sizeof(permission.nonce.b));
    if (encrypt_permission_body(&permission, &body, reply_key) == 0) {
        HashT hash = hash_perm(&permission);
        if (sign_hash(&receiver->priv, &permission.signature, &hash) == 0) {
            *out = permission;
            result = 0;
        }
    }

done:
    sodium_memzero(&body, sizeof(body));
    sodium_memzero(&permission, sizeof(permission));
    return result;
}

int open_feed_invitation_reply(
    HashT* destination_feed_id, const Perm* permission, const FeedInvitation* original,
    const HashT* expected_source_feed_id, const Key* reply_key
) {
    if (!destination_feed_id || !permission || !original || !expected_source_feed_id || !reply_key ||
        permission->kind != PERMISSION_FEED || sodium_init() < 0 ||
        memcmp(permission->giver.b, original->recipient.b, KEY_SIZE) != 0 ||
        memcmp(permission->recipient.b, original->sender.b, KEY_SIZE) != 0) {
        return -1;
    }
    HashT hash = hash_perm(permission);
    if (!valid_signature(&original->recipient, &permission->signature, &hash)) {
        return -1;
    }

    PermissionBody body = {0};
    HashT invitation_hash = hash_feed_invitation(original);
    int result = -1;
    if (decrypt_permission_body(&body, permission, reply_key) == 0 &&
        hash_is_equal(&body.source_feed_id, expected_source_feed_id) &&
        hash_is_equal(&body.invitation_hash, &invitation_hash)) {
        *destination_feed_id = body.destination_feed_id;
        result = 0;
    }

    sodium_memzero(&body, sizeof(body));
    return result;
}
