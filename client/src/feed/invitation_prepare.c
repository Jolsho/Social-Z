/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "client.h"
#include "feed/invitation_prepare.h"
#include "sz_common/crypto.h"
#include "sz_common/hash.h"
#include <sodium.h>

int feed_invitation_prepare(
    struct Client* cli, FeedInvitation* out, const HashT* source_feed_id,
    const Key* recipient, uint64_t now, uint64_t expires_at
) {
    if (!cli || !cli->logged_in || !out || !source_feed_id || !recipient) {
        return CLIENT_ERR;
    }
    const Contact* contact = contact_list_find_by_key(&cli->contacts, recipient);
    if (!contact || !feed_collection_find(&cli->feeds, source_feed_id) || now >= expires_at) {
        return CLIENT_DENIED;
    }

    // The recipient must still hold this exact CONTACT permission when replying.
    FeedInvitationBody body = {.source_feed_id = *source_feed_id,
        .contact_hash = contact->issued_contact_permission_hash};
    Key rx = {0}, tx = {0};
    int result = CLIENT_ERR;
    if (auth_session_keys(&rx, &tx, &cli->keys, &contact->public_key, false) == 0 &&
        create_feed_invitation(out, &cli->keys, &contact->public_key,
            &body, expires_at, &tx) == FEED_INVITATION_OK) {
        result = CLIENT_OK;
    }

    sodium_memzero(&rx, sizeof(rx));
    sodium_memzero(&tx, sizeof(tx));
    return result;
}

int feed_invitation_reply_prepare(
    struct Client* cli, Perm* out, const FeedInvitation* invitation,
    const HashT* destination_feed_id, uint64_t now
) {
    if (!cli || !cli->logged_in || !out || !invitation || !destination_feed_id) {
        return CLIENT_ERR;
    }
    const Contact* contact = contact_list_find_by_key(&cli->contacts, &invitation->sender);
    if (!contact || !feed_collection_find(&cli->feeds, destination_feed_id)) {
        return CLIENT_DENIED;
    }

    // Bob receives Alice's invitation with rx and encrypts his permission with tx.
    Key rx = {0}, tx = {0};
    int result = CLIENT_ERR;
    if (auth_session_keys(&rx, &tx, &cli->keys, &contact->public_key, true) == 0) {
        HashT contact_hash = hash_perm(&contact->received_permission);
        FeedInvitationResult prepared = create_feed_invitation_reply(
            out, invitation, &cli->keys, &contact->public_key, &contact_hash,
            &contact->issued_contact_permission_hash, destination_feed_id, now, &rx, &tx
        );
        if (prepared == FEED_INVITATION_OK) {
            result = CLIENT_OK;
        } else if (prepared == FEED_INVITATION_DENIED) {
            result = CLIENT_DENIED;
        }
    }

    sodium_memzero(&rx, sizeof(rx));
    sodium_memzero(&tx, sizeof(tx));
    return result;
}

