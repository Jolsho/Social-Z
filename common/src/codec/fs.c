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

void marshal_voucher_prefix(uint8_t* out, const Voucher* voucher) {
    const uint8_t header[4] = {0, 1, 0, 9}; // Big-endian version 1, voucher kind 9.
    memcpy(out, header, sizeof(header));
    memcpy(out + 4, voucher->sender.b, KEY_SIZE);
    memcpy(out + 36, voucher->recipient.b, KEY_SIZE);
    memcpy(out + 68, voucher->package_hash.b, HASH_SIZE);

    // Size and expiry have fixed wire widths, independent of size_t and time_t.
    for (size_t i = 0; i < 8; i++) {
        out[107 - i] = (uint8_t)(voucher->package_size >> (8 * i));
        out[115 - i] = (uint8_t)(voucher->expires_at >> (8 * i));
    }
    memcpy(out + 116, voucher->permission_hash.b, HASH_SIZE);
    memcpy(out + 148, voucher->source_peer_key.b, KEY_SIZE);
    memcpy(out + 180, voucher->source_label.b, HASH_SIZE);
}

size_t marshal_voucher(uint8_t* out, const Voucher* voucher) {
    if (!out || !voucher) {
        return 0;
    }

    marshal_voucher_prefix(out, voucher);
    memcpy(out + VOUCHER_PREFIX_SIZE, voucher->encrypted_key, VOUCHER_KEY_SIZE);
    memcpy(out + VOUCHER_PREFIX_SIZE + VOUCHER_KEY_SIZE, voucher->signature.b, SIGNATURE_SIZE);
    return VOUCHER_SIZE;
}

size_t unmarshal_voucher(const uint8_t* bytes, size_t size, Voucher* voucher) {
    if (!bytes || !voucher || size < VOUCHER_SIZE ||
        bytes[0] != 0 || bytes[1] != 1 || bytes[2] != 0 || bytes[3] != 9) {
        return 0;
    }

    Voucher parsed = {0};
    memcpy(parsed.sender.b, bytes + 4, KEY_SIZE);
    memcpy(parsed.recipient.b, bytes + 36, KEY_SIZE);
    memcpy(parsed.package_hash.b, bytes + 68, HASH_SIZE);
    for (size_t i = 0; i < 8; i++) {
        parsed.package_size = (parsed.package_size << 8) | bytes[100 + i];
        parsed.expires_at = (parsed.expires_at << 8) | bytes[108 + i];
    }
    memcpy(parsed.permission_hash.b, bytes + 116, HASH_SIZE);
    memcpy(parsed.source_peer_key.b, bytes + 148, KEY_SIZE);
    memcpy(parsed.source_label.b, bytes + 180, HASH_SIZE);
    memcpy(parsed.encrypted_key, bytes + VOUCHER_PREFIX_SIZE, VOUCHER_KEY_SIZE);
    memcpy(parsed.signature.b, bytes + VOUCHER_PREFIX_SIZE + VOUCHER_KEY_SIZE, SIGNATURE_SIZE);
    *voucher = parsed;
    return VOUCHER_SIZE;
}

HashT hash_voucher(const Voucher* voucher) {
    static const uint8_t domain[] = "sz/voucher";
    uint8_t prefix[VOUCHER_PREFIX_SIZE];
    marshal_voucher_prefix(prefix, voucher);

    Hasher hasher = new_hasher();
    hash_update(&hasher, domain, sizeof(domain) - 1);
    hash_update(&hasher, prefix, sizeof(prefix));
    hash_update(&hasher, voucher->encrypted_key, VOUCHER_KEY_SIZE);
    return hash_finalize(&hasher);
}
