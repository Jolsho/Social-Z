/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#pragma once

#include "sz_common/codec.h"

typedef enum VoucherResult {
    VOUCHER_ERROR = -1,
    VOUCHER_OK = 0,
    VOUCHER_DENIED = 1,
} VoucherResult;

// Fill recipient, package hash/size, expiry, and FEED permission hash before sealing.
// Sets sender, wraps the existing package key with a fresh stream header, then signs the voucher.
// shared_key is the sender's transmit key for this recipient; no key exchange happens here.
// Supply public fields from already validated state and choose expiry before calling.
// Permission validation belongs at recipient-list admission/updates, not in this per-voucher helper.
VoucherResult seal_voucher(
    Voucher* voucher, const KeyPair* sender, const Key* package_key, const Key* shared_key
);

// Verify expected identities, signature, and expiry before releasing the unwrapped package key.
// shared_key is the recipient's matching receive key; now is caller-supplied UTC seconds.
// Deny at now >= expires_at. Permission registration, parent validity, and routing are caller checks.
VoucherResult open_voucher(
    Key* package_key, const Voucher* voucher, const Key* expected_sender,
    const Key* expected_recipient, uint64_t now, const Key* shared_key
);

// OK publishes the result; DENIED means expiry; ERROR means invalid input, signature, or ciphertext.
// Both functions reject zero package size, allocate nothing, retain no pointers, and clear scratch keys.
// Failure leaves outputs unchanged. Inputs must not overlap outputs; sealing updates its voucher in place.
