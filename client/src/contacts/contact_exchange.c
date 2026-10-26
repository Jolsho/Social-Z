/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "client.h"
#include "contacts/contact_exchange.h"
#include "contacts/contact_page_requests.h"
#include "contacts/pending_contacts.h"
#include "permissions/permission.h"
#include "permissions/permission_requests.h"
#include "sz_common/crypto.h"
#include "sz_common/hash.h"
#include <stdlib.h>

static void contact_exchange_completed(struct Client* cli, ContextID id, int result, void* context) {
    (void)id;
    ContactExchange* exchange = context;

    if (exchange->phase == CONTACT_EXCHANGE_PERSISTING && result == CLIENT_PARSE_DONE) {
        HashT hash = hash_perm(&exchange->permission);
        exchange->phase = CONTACT_EXCHANGE_REGISTERING;
        result = permissions_update(cli, REQUEST_NEW_PERMISSIONS, &hash, 1,
            contact_exchange_completed, exchange, &exchange->request);
        if (result == CLIENT_OK) {
            return;
        }
    }

    if (exchange->phase == CONTACT_EXCHANGE_SAVING && result == CLIENT_PARSE_DONE) {
        // A stored contact retains its issued hash, so a leftover pending record is harmless.
        pending_contacts_prune(&cli->pending_contacts, &cli->contacts);
        exchange->phase = CONTACT_EXCHANGE_CLEANING;
        if (pending_contacts_put(
                cli, contact_exchange_completed, exchange, &exchange->request
            ) == CLIENT_OK) {
            return;
        }
    }

    if (exchange->phase == CONTACT_EXCHANGE_CLEANING) {
        exchange->phase = CONTACT_EXCHANGE_COMPLETE;
        result = CLIENT_PARSE_DONE; // Contact storage succeeded even if pending cleanup did not.
    } else if (exchange->phase == CONTACT_EXCHANGE_SAVING) {
        exchange->phase = CONTACT_EXCHANGE_READY;
    } else {
        exchange->phase = result == CLIENT_PARSE_DONE
            ? CONTACT_EXCHANGE_READY : CONTACT_EXCHANGE_PREPARED;
    }

    exchange->request = 0;
    if (exchange->ready) {
        exchange->ready(cli, exchange, result, exchange->context);
    }
}

int contact_exchange_begin(
    struct Client* cli, ContactExchange* exchange, const Key* peer,
    ContactExchangeCallback ready, void* context
) {
    if (!cli || !cli->logged_in || !exchange || !peer ||
        (exchange->phase != CONTACT_EXCHANGE_EMPTY && exchange->phase != CONTACT_EXCHANGE_PREPARED) ||
        contact_list_find_by_key(&cli->contacts, peer)) {
        return CLIENT_ERR;
    }

    if (cli->pending_contacts.request) {
        return CLIENT_CONN_BUSY;
    }

    Perm* pending = pending_contact_find(&cli->pending_contacts, peer);
    if (exchange->phase == CONTACT_EXCHANGE_EMPTY) {
        if (pending) {
            exchange->permission = *pending;
        } else if (create_contact_permission(&exchange->permission, &cli->keys, peer) != 0) {
            return CLIENT_ERR;
        }
        exchange->phase = CONTACT_EXCHANGE_PREPARED;
    } else if (memcmp(exchange->permission.recipient.b, peer->b, KEY_SIZE) != 0 ||
               memcmp(exchange->permission.giver.b, cli->keys.pub.b, KEY_SIZE) != 0) {
        return CLIENT_ERR;
    }

    // The durable list retains the exact permission even when registration has an uncertain outcome.
    if (!pending) {
        size_t count = cli->pending_contacts.size;
        if (count >= SIZE_MAX / sizeof(Perm)) {
            return CLIENT_ERR;
        }
        Perm* permissions = realloc(cli->pending_contacts.permissions,
                                    (count + 1) * sizeof(Perm));
        if (!permissions) {
            return CLIENT_ERR;
        }
        cli->pending_contacts.permissions = permissions;
        permissions[count] = exchange->permission;
        cli->pending_contacts.size++;
    } else {
        HashT saved = hash_perm(pending);
        HashT current = hash_perm(&exchange->permission);
        if (!hash_is_equal(&saved, &current)) {
            return CLIENT_ERR;
        }
    }

    exchange->ready = ready;
    exchange->context = context;
    exchange->phase = CONTACT_EXCHANGE_PERSISTING;
    int result = pending_contacts_put(cli, contact_exchange_completed, exchange, &exchange->request);
    if (result != CLIENT_OK) {
        exchange->phase = CONTACT_EXCHANGE_PREPARED;
        exchange->request = 0;
    }

    return result;
}

int contact_exchange_finish(
    struct Client* cli, ContactExchange* exchange, const Perm* scanned,
    const char* name, size_t name_size
) {
    if (!cli || !cli->logged_in || !exchange || !scanned || !name ||
        name_size > CONTACT_NAME_MAX_SIZE || exchange->phase != CONTACT_EXCHANGE_READY ||
        scanned->kind != PERMISSION_CONTACT ||
        memcmp(exchange->permission.giver.b, cli->keys.pub.b, KEY_SIZE) != 0 ||
        memcmp(scanned->recipient.b, cli->keys.pub.b, KEY_SIZE) != 0 ||
        memcmp(scanned->giver.b, exchange->permission.recipient.b, KEY_SIZE) != 0 ||
        contact_list_find_by_key(&cli->contacts, &scanned->giver)) {
        return CLIENT_ERR;
    }
    HashT received_hash = hash_perm(scanned);
    if (!valid_signature(&scanned->giver, &scanned->signature, &received_hash)) {
        return CLIENT_ERR;
    }

    Contact contact = {
        .public_key = scanned->giver,
        .received_permission = *scanned,
        .issued_contact_permission_hash = hash_perm(&exchange->permission),
        .name = (char*)name,
        .name_size = (uint8_t)name_size,
    };
    exchange->phase = CONTACT_EXCHANGE_SAVING;
    int result = contact_save(cli, &contact, contact_exchange_completed, exchange, &exchange->request);
    if (result != CLIENT_OK) {
        exchange->phase = CONTACT_EXCHANGE_READY;
        exchange->request = 0;
    }
    return result;
}
