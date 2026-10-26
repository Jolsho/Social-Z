/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "client.h"
#include "contacts/contact_exchange.h"
#include "contacts/contact_page_requests.h"
#include "permissions/permission.h"
#include "permissions/permission_requests.h"
#include "sz_common/crypto.h"

static void contact_exchange_completed(struct Client* cli, ContextID id, int result, void* context) {
    (void)id;
    ContactExchange* exchange = context;
    if (exchange->phase == CONTACT_EXCHANGE_REGISTERING) {
        exchange->phase = result == CLIENT_PARSE_DONE
            ? CONTACT_EXCHANGE_READY : CONTACT_EXCHANGE_PREPARED;
    } else {
        exchange->phase = result == CLIENT_PARSE_DONE
            ? CONTACT_EXCHANGE_COMPLETE : CONTACT_EXCHANGE_READY;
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
    if (exchange->phase == CONTACT_EXCHANGE_EMPTY) {
        if (create_contact_permission(&exchange->permission, &cli->keys, peer) != 0) {
            return CLIENT_ERR;
        }
        exchange->phase = CONTACT_EXCHANGE_PREPARED;
    } else if (memcmp(exchange->permission.recipient.b, peer->b, KEY_SIZE) != 0 ||
               memcmp(exchange->permission.giver.b, cli->keys.pub.b, KEY_SIZE) != 0) {
        return CLIENT_ERR;
    }

    HashT hash = hash_perm(&exchange->permission);
    exchange->ready = ready;
    exchange->context = context;
    exchange->phase = CONTACT_EXCHANGE_REGISTERING;
    int result = permissions_update(cli, REQUEST_NEW_PERMISSIONS, &hash, 1,
        contact_exchange_completed, exchange, &exchange->request);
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
