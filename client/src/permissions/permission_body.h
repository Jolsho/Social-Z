/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#pragma once

#include "sz_common/codec.h"

typedef struct PermissionBody {
    HashT source_feed_id;
    HashT destination_feed_id;
    HashT invitation_hash;
} PermissionBody;

/* Client-only plaintext: version:u16=1, then the three 32-byte fields above.
 * CONTACT requires all fields zero; FEED carries the source, destination, and invitation.
 * Zero padding fills one final encrypted record inside Perm.data[256].
 * The giver, recipient, kind, and outer nonce are authenticated alongside the body.
 * Supply an already-derived shared peer key; no keys or borrowed inputs are retained.
 * Fill the public fields and fresh outer nonce before encrypting, then sign hash_perm().
 * Verify the giver's signature and expected identities before trusting a decrypted body.
 * These functions handle body encoding/encryption only, without signing or key exchange.
 * Outputs must not overlap borrowed inputs.
 * Return 0 or -1; failed calls leave outputs unchanged. Neither call allocates.
 */
int encrypt_permission_body(Perm* permission, const PermissionBody* body, const Key* key);
int decrypt_permission_body(PermissionBody* body, const Perm* permission, const Key* key);
