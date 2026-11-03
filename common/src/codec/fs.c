/*
 * Copyright (c) 2026 Jolsho
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "sz_common/codec.h"
#include "sz_common/hash.h"
#include <string.h>

_Static_assert(
    KEY_SIZE == 32 && HASH_SIZE == 32 && NONCE_SIZE == 8 &&
    PERM_DATA_SIZE == 139 && SIGNATURE_SIZE == 64,
    "Permission wire offsets"
);

size_t marshal_perm(uint8_t* out, const Perm* p) {
    if (!out || !p || (p->kind != PERMISSION_CONTACT && p->kind != PERMISSION_FEED)) {
        return 0;
    }

    memcpy(out, p->giver.b, KEY_SIZE);
    memcpy(out + 32, p->recipient.b, KEY_SIZE);
    out[64] = (uint8_t)((uint16_t)p->kind >> 8);
    out[65] = (uint8_t)p->kind;

    // The nonce and encrypted body are opaque byte arrays, not native integers.
    memcpy(out + 66, p->nonce.b, NONCE_SIZE);
    size_t cursor = 74;
    if (p->kind == PERMISSION_FEED) {
        memcpy(out + cursor, p->contact_hash.b, HASH_SIZE);
        cursor += HASH_SIZE;
        memcpy(out + cursor, p->data, PERM_DATA_SIZE);
        cursor += PERM_DATA_SIZE;
    }

    memcpy(out + cursor, p->signature.b, SIGNATURE_SIZE);
    return cursor + SIGNATURE_SIZE;
}

size_t unmarshal_perm(const uint8_t* bytes, size_t size, Perm* p) {
    if (!bytes || !p || size < CONTACT_PERMISSION_SIZE) {
        return 0;
    }
    uint16_t kind = ((uint16_t)bytes[64] << 8) | bytes[65];
    if (kind != PERMISSION_CONTACT && kind != PERMISSION_FEED) {
        return 0;
    }

    size_t consumed = kind == PERMISSION_FEED ? FEED_PERMISSION_SIZE : CONTACT_PERMISSION_SIZE;
    if (size < consumed) {
        return 0;
    }

    Perm parsed = {0};
    memcpy(parsed.giver.b, bytes, KEY_SIZE);
    memcpy(parsed.recipient.b, bytes + 32, KEY_SIZE);
    parsed.kind = (PermissionKind)kind;
    memcpy(parsed.nonce.b, bytes + 66, NONCE_SIZE);
    size_t cursor = 74;
    if (kind == PERMISSION_FEED) {
        memcpy(parsed.contact_hash.b, bytes + cursor, HASH_SIZE);
        cursor += HASH_SIZE;
        memcpy(parsed.data, bytes + cursor, PERM_DATA_SIZE);
        cursor += PERM_DATA_SIZE;
    }
    memcpy(parsed.signature.b, bytes + cursor, SIGNATURE_SIZE);
    *p = parsed;
    return consumed;
}

HashT hash_perm(const Perm* p) {
    uint8_t kind[2] = {(uint8_t)((uint16_t)p->kind >> 8), (uint8_t)p->kind};
    Hasher h = new_hasher();
    hash_update(&h, p->giver.b, KEY_SIZE);
    hash_update(&h, p->recipient.b, KEY_SIZE);
    hash_update(&h, kind, sizeof(kind));
    hash_update(&h, p->nonce.b, NONCE_SIZE);
    if (p->kind == PERMISSION_FEED) {
        hash_update(&h, p->contact_hash.b, HASH_SIZE);
        hash_update(&h, p->data, PERM_DATA_SIZE);
    }
    return hash_finalize(&h);
}

size_t marshal_voucher(uint8_t* pb, Voucher* v) {
    memcpy(pb, v, sizeof(Voucher));
    return sizeof(Voucher);
}
size_t unmarshal_voucher(uint8_t* pb, Voucher* v) {
    memcpy(v, pb, sizeof(Voucher));
    return sizeof(Voucher);
}
HashT hash_voucher(Voucher* v) {
    Hasher h = new_hasher();
    hash_update(&h, v->to.b, KEY_SIZE);
    hash_update(&h, v->from.b, KEY_SIZE);
    hash_update(&h, v->file_hash.b, HASH_SIZE);

    hash_update(&h, (uint8_t*)(&v->expiration), sizeof(time_t));
    hash_update(&h, v->data, VOUCH_DATA_SIZE);
    return hash_finalize(&h);
}
