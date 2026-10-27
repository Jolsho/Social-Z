/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "client.h"
#include "feed/permission_register.h"
#include "contacts/contact_page_requests.h"
#include "permissions/permission_requests.h"
#include "sz_common/crypto.h"
#include "sz_common/hash.h"
#include <sodium.h>
#include <stdlib.h>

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
            destination_feed_id, now, &rx, &tx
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

static void feed_permission_request_completed(struct Client* cli, ContextID id, int result, void* context) {
    (void)id;
    FeedPermissionRegistration* registration = context;
    if (registration->saving && result == CLIENT_PARSE_DONE) {
        // The hash is durable now, so even an uncertain registration can later be revoked.
        registration->saving = false;
        result = permissions_update(cli, REQUEST_NEW_PERMISSIONS, &registration->hash, 1,
            feed_permission_request_completed, registration, &registration->request);
        if (result == CLIENT_OK) {
            return;
        }
    }

    registration->request = 0;
    registration->saving = false;
    if (registration->ready) {
        registration->ready(cli, registration, result, registration->context);
    }
}

int feed_permission_register(
    struct Client* cli, FeedPermissionRegistration* registration, const Perm* permission,
    FeedPermissionCallback ready, void* context
) {
    if (!cli || !cli->logged_in || !registration || !permission ||
        permission->kind != PERMISSION_FEED ||
        memcmp(permission->giver.b, cli->keys.pub.b, KEY_SIZE) != 0) {
        return CLIENT_ERR;
    }
    if (registration->request) {
        return CLIENT_CONN_BUSY;
    }
    const Contact* contact = contact_list_find_by_key(&cli->contacts, &permission->recipient);
    HashT hash = hash_perm(permission);
    if (!contact || !valid_signature(&cli->keys.pub, &permission->signature, &hash)) {
        return CLIENT_ERR;
    }

    registration->hash = hash;
    registration->ready = ready;
    registration->context = context;
    registration->saving = false;
    for (size_t i = 0; i < contact->issued_feed_permission_count; i++) {
        if (hash_is_equal(&contact->issued_feed_permission_hashes[i], &hash)) {
            // Retrying registers the same identity without growing or rewriting the contact again.
            return permissions_update(cli, REQUEST_NEW_PERMISSIONS, &hash, 1,
                feed_permission_request_completed, registration, &registration->request);
        }
    }

    size_t count = contact->issued_feed_permission_count;
    if (count == UINT32_MAX || count >= SIZE_MAX / sizeof(HashT)) {
        return CLIENT_ERR;
    }
    HashT* hashes = malloc((count + 1) * sizeof(HashT));
    if (!hashes) {
        return CLIENT_ERR;
    }
    if (count) {
        memcpy(hashes, contact->issued_feed_permission_hashes, count * sizeof(HashT));
    }
    hashes[count] = hash;
    Contact draft = *contact;
    draft.issued_feed_permission_hashes = hashes;
    draft.issued_feed_permission_count++;

    // contact_save copies the draft; no live pointers or temporary hash arrays cross this call.
    registration->saving = true;
    int result = contact_save(
        cli, &draft, feed_permission_request_completed, registration, &registration->request
    );
    free(hashes);
    if (result != CLIENT_OK) {
        registration->saving = false;
    }
    return result;
}
