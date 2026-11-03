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

/* FEED-only plaintext: version:u16=1, then the three 32-byte fields above.
 * One final encrypted record and its stream header fill Perm.data[139], without padding.
 * CONTACT has no body and must be signed directly, without calling these helpers.
 * The giver, recipient, kind, outer nonce, and parent contact hash are authenticated with the body.
 * Supply an already-derived shared peer key; no keys or borrowed inputs are retained.
 * Fill the public fields and fresh outer nonce before encrypting, then sign hash_perm().
 * Verify the giver's signature and expected identities before trusting a decrypted body.
 * These functions handle body encoding/encryption only, without signing or key exchange.
 * Outputs must not overlap borrowed inputs.
 * Return 0 or -1; failed calls leave outputs unchanged. Neither call allocates.
 */
int encrypt_permission_body(Perm* permission, const PermissionBody* body, const Key* key);
int decrypt_permission_body(PermissionBody* body, const Perm* permission, const Key* key);
