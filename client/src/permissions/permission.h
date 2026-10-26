/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#pragma once

#include "sz_common/codec.h"

// Create a CONTACT permission for recipient, signed by giver, with a fresh nonce and no body.
// Return 0 or -1; failure leaves output unchanged. No allocation or network request.
// Register hash_perm(out) with the giver's node before offering the grant to its recipient.
int create_contact_permission(Perm* out, const KeyPair* giver, const Key* recipient);
