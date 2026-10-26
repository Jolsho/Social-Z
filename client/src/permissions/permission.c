/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "permissions/permission.h"
#include "sz_common/crypto.h"
#include <sodium.h>

int create_contact_permission(Perm* out, const KeyPair* giver, const Key* recipient) {
    if (!out || !giver || !recipient || sodium_init() < 0) {
        return -1;
    }

    Perm permission = {
        .giver = giver->pub, .recipient = *recipient, .kind = PERMISSION_CONTACT,
    };
    randombytes_buf(permission.nonce.b, sizeof(permission.nonce.b));
    HashT hash = hash_perm(&permission);
    if (sign_hash(&giver->priv, &permission.signature, &hash) != 0) {
        return -1;
    }

    *out = permission;
    return 0;
}
