/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "client.h"
#include "feed/voucher_receive.h"
#include "feed/voucher.h"
#include "permissions/permission_body.h"
#include "sz_client/limits.h"
#include "sz_common/crypto.h"
#include "sz_common/hash.h"
#include <sodium.h>

int voucher_prepare_post(
    struct Client* cli, HashT* destination_feed_id, uint8_t post[POST_SIZE],
    const VoucherSubmission* packet
) {
    if (!cli || !cli->logged_in || !destination_feed_id || !post || !packet) {
        return CLIENT_ERR;
    }

    const Voucher* voucher = &packet->voucher;
    const Contact* contact = contact_list_find_by_key(&cli->contacts, &voucher->sender);
    if (!contact) {
        return CLIENT_DENIED;
    }

    if (packet->contact.kind != PERMISSION_CONTACT || packet->feed.kind != PERMISSION_FEED ||
        memcmp(packet->contact.giver.b, cli->keys.pub.b, KEY_SIZE) != 0 ||
        memcmp(packet->feed.giver.b, cli->keys.pub.b, KEY_SIZE) != 0 ||
        memcmp(packet->contact.recipient.b, contact->public_key.b, KEY_SIZE) != 0 ||
        memcmp(packet->feed.recipient.b, contact->public_key.b, KEY_SIZE) != 0 ||
        memcmp(voucher->recipient.b, cli->keys.pub.b, KEY_SIZE) != 0) {
        return CLIENT_ERR;
    }

    // Both permissions were issued by us. Match their current identities before opening private bytes.
    HashT contact_hash = hash_perm(&packet->contact);
    HashT feed_hash = hash_perm(&packet->feed);
    if (!hash_is_equal(&contact_hash, &contact->issued_contact_permission_hash) ||
        !hash_is_equal(&packet->feed.contact_hash, &contact_hash) ||
        !hash_is_equal(&voucher->permission_hash, &feed_hash)) {
        return CLIENT_DENIED;
    }

    size_t permission_index = 0;
    while (permission_index < contact->issued_feed_permission_count &&
           !hash_is_equal(&contact->issued_feed_permission_hashes[permission_index], &feed_hash)) {
        permission_index++;
    }
    if (permission_index == contact->issued_feed_permission_count ||
        voucher->package_size > SZ_PACKAGE_CIPHERTEXT_MAX) {
        return CLIENT_DENIED;
    }

    // Permission hashes exclude signatures, so matching a saved hash does not replace this check.
    if (!valid_signature(&cli->keys.pub, &packet->contact.signature, &contact_hash) ||
        !valid_signature(&cli->keys.pub, &packet->feed.signature, &feed_hash)) {
        return CLIENT_ERR;
    }

    Key rx = {0}, tx = {0}, package_key = {0};
    PermissionBody routing = {0};
    int result = CLIENT_ERR;

    // Our reply's transmit key opens the FEED body; our receive key opens the sender's voucher.
    if (auth_session_keys(&rx, &tx, &cli->keys, &contact->public_key, true) != 0 ||
        decrypt_permission_body(&routing, &packet->feed, &tx) != 0) {
        goto done;
    }

    if (!feed_collection_find(&cli->feeds, &routing.destination_feed_id)) {
        result = CLIENT_DENIED;
        goto done;
    }

    VoucherResult opened = open_voucher(
        &package_key, voucher, &contact->public_key, &cli->keys.pub, &rx
    );
    if (opened != VOUCHER_OK) {
        goto done;
    }

    // Publish only the final metadata; no package bytes or loaded feed pages are needed here.
    *destination_feed_id = routing.destination_feed_id;
    memcpy(post + POST_ORIGIN_OFFSET, voucher->sender.b, KEY_SIZE);
    memcpy(post + POST_PACKAGE_HASH_OFFSET, voucher->package_hash.b, HASH_SIZE);
    memcpy(post + POST_PACKAGE_KEY_OFFSET, package_key.b, KEY_SIZE);
    // The destination feed assigns the post number when it appends this entry.
    memset(post + POST_NUMBER_OFFSET, 0, 8);
    // The recipient node currently stores its copy under the ciphertext hash.
    memcpy(post + POST_PACKAGE_LABEL_OFFSET, voucher->package_hash.b, HASH_SIZE);
    result = CLIENT_OK;

done:
    sodium_memzero(&rx, sizeof(rx));
    sodium_memzero(&tx, sizeof(tx));
    sodium_memzero(&package_key, sizeof(package_key));
    sodium_memzero(&routing, sizeof(routing));
    return result;
}
