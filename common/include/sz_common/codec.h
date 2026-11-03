/*
 * Copyright (c) 2026 Jolsho
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#pragma once
#include <assert.h>
#include <string.h>
#include <time.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef uint16_t ConnID;
typedef int SSID;
typedef int TrxID;
typedef int16_t PktCode;

#define HASH_SIZE 32
typedef struct HashT {
    unsigned char b[HASH_SIZE];
} HashT;

#define KEY_SIZE 32
typedef struct Key {
    unsigned char b[KEY_SIZE];
} Key;

#define SIGNING_KEY_SIZE 64
typedef struct SigningKey {
    unsigned char b[SIGNING_KEY_SIZE];
} SigningKey;

typedef struct KeyPair {
    SigningKey priv;
    Key pub;
} KeyPair;

typedef struct ExchangeKeyPair {
    Key priv;
    Key pub;
} ExchangeKeyPair;

#define SIGNATURE_SIZE 64
typedef struct Signature {
    unsigned char b[SIGNATURE_SIZE];
} Signature;

#define NONCE_SIZE 8
typedef struct Nonce {
    unsigned char b[NONCE_SIZE];
} Nonce;

typedef struct Card {
    int     id;
    HashT   hash;
    int     created_at;
} __attribute__((aligned(8))) Card;

#define PERM_DATA_SIZE 139
#define CONTACT_PERMISSION_SIZE (2 * KEY_SIZE + 2 + NONCE_SIZE + SIGNATURE_SIZE)
#define FEED_PERMISSION_PREFIX_SIZE (2 * KEY_SIZE + 2 + NONCE_SIZE + HASH_SIZE)
#define FEED_PERMISSION_SIZE (CONTACT_PERMISSION_SIZE + HASH_SIZE + PERM_DATA_SIZE)
#define PERMISSION_MAX_SIZE FEED_PERMISSION_SIZE

typedef enum PermissionKind {
    PERMISSION_CONTACT = 1,
    PERMISSION_FEED = 2,
} PermissionKind;

typedef struct Perm {
    Key         giver;
    Key         recipient;
    PermissionKind kind;
    Nonce       nonce;
    HashT       contact_hash; // FEED only: the CONTACT permission this giver issued to this holder.
    uint8_t     data[PERM_DATA_SIZE]; // Encrypted body; the node does not interpret it.
    Signature   signature;
} __attribute__((aligned(8))) Perm;

// Wire: giver:32, recipient:32, kind:u16 big-endian, nonce:8, optional FEED fields, signature:64.
// CONTACT has no extra fields (138 bytes); FEED adds contact_hash:32 and data:139 (309 bytes total).
// The public parent hash is signed; source/destination feed IDs remain encrypted in data.
// Marshal requires capacity for the selected kind; parse consumes one prefix record.
// Return bytes written/consumed or zero on failure; failed calls leave outputs unchanged.
// Inputs and outputs must not overlap.
HashT hash_perm(const Perm* p); // Hashes the wire fields through body, excluding signature.
size_t marshal_perm(uint8_t* out, const Perm* p);
size_t unmarshal_perm(const uint8_t* bytes, size_t size, Perm* p);


#define VOUCH_DATA_SIZE 256
typedef struct Voucher {
    Key         to;
    Key         from;

    HashT       file_hash;
    size_t      file_size;
    time_t      expiration;

    unsigned char   data[VOUCH_DATA_SIZE];
    Signature       signature;

} __attribute__((aligned(8))) Voucher;
HashT hash_voucher(Voucher* v);
size_t marshal_voucher(uint8_t* pb, Voucher* v);
size_t unmarshal_voucher(uint8_t* pb, Voucher* v);

#ifdef __cplusplus
}
#endif
