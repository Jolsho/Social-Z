/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "permissions/permission.h"
#include "sz_common/crypto.h"
#include "sz_common/hash.h"
#include <assert.h>
#include <sodium.h>

int main(void) {
    KeyPair giver, recipient;
    assert(new_keypair(&giver) == 0 && new_keypair(&recipient) == 0);
    Perm permission;
    assert(create_contact_permission(&permission, &giver, &recipient.pub) == 0);
    assert(permission.kind == PERMISSION_CONTACT);
    assert(memcmp(permission.giver.b, giver.pub.b, KEY_SIZE) == 0);
    assert(memcmp(permission.recipient.b, recipient.pub.b, KEY_SIZE) == 0);
    assert(sodium_is_zero(permission.data, sizeof(permission.data)));

    // The permission survives its canonical wire encoding, ready to hand to the intended peer.
    uint8_t wire[CONTACT_PERMISSION_SIZE];
    assert(marshal_perm(wire, &permission) == sizeof(wire));
    Perm received;
    assert(unmarshal_perm(wire, sizeof(wire), &received) == sizeof(wire));
    HashT hash = hash_perm(&received);
    assert(valid_signature(&giver.pub, &received.signature, &hash));
    assert(!valid_signature(&recipient.pub, &received.signature, &hash));
    received.recipient.b[0] ^= 1;
    HashT changed = hash_perm(&received);
    assert(!valid_signature(&giver.pub, &received.signature, &changed));

    Perm another;
    assert(create_contact_permission(&another, &giver, &recipient.pub) == 0);
    changed = hash_perm(&another);
    assert(!hash_is_equal(&hash, &changed)); // A fresh permission has its own revocable identity.
    sodium_memzero(&giver, sizeof(giver));
    sodium_memzero(&recipient, sizeof(recipient));
    return 0;
}
