/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#pragma once

#include "feed/post.h"
#include "sz_client/client.h"
#include "sz_common/requests/voucher_batch.h"

// Check one ready packet against current contacts and locally retained issued-permission hashes.
// Verify permissions, decrypt the FEED destination, and unwrap the voucher's package key.
// Success returns CLIENT_OK with a local feed ID and packed originator/hash/key post bytes.
// CLIENT_DENIED means missing/stale authorization, a missing destination, or an oversized package.
// CLIENT_ERR means invalid input, identities, signatures, or encrypted contents.
// The node enforces expiry during redemption; completed deliveries have separate ready-list retention.
// No allocation, I/O, feed changes, or retained pointers.
// Outputs stay unchanged on failure; keep them separate from each other, the packet, and live client data.
// Node admission must still enforce actual permission registration; local hashes are not a node acknowledgement.
// The caller handles feed deduplication/persistence, then acknowledges the ready voucher.
int voucher_prepare_post(
    struct Client* cli, HashT* destination_feed_id, uint8_t post[POST_SIZE],
    const VoucherSubmission* packet
);
