/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#pragma once

#include "feed/invitation.h"
#include "sz_client/client.h"

// Prepare Alice's invitation for an existing source feed and current contact Bob.
// Bind the private body to the CONTACT hash Alice issued to Bob, and derive the peer transmit key.
// now and expires_at are caller-supplied UTC seconds; deny at now >= expires_at.
// No allocation, I/O, pending registry, or retained input pointers. Output stays unchanged on failure.
// CLIENT_DENIED means a missing source/contact or expired deadline; CLIENT_ERR means invalid input/crypto.
// Keep out outside live client data. The caller owns delivery and chooses a short invitation lifetime.
int feed_invitation_prepare(
    struct Client* cli, FeedInvitation* out, const HashT* source_feed_id,
    const Key* recipient, uint64_t now, uint64_t expires_at
);

// Prepare Bob's reply for an existing local destination feed and current contact Alice.
// Derive peer keys, verify/decrypt her invitation, and match its CONTACT hash to our received permission.
// Bind the returned FEED permission to the CONTACT hash we issued to Alice.
// now is fresh caller-supplied UTC seconds. No allocation, I/O, or retained input pointers.
// CLIENT_DENIED means expiry, a stale contact binding, or a missing contact/destination feed.
// CLIENT_ERR means invalid input/crypto. A failure leaves out unchanged; keep it outside live client data.
// Then pass the resulting permission to feed_permission_register(); retain it for retries and delivery.
// Offer the unchanged invitation and permission only after registration succeeds and expiry is rechecked.
int feed_invitation_reply_prepare(
    struct Client* cli, Perm* out, const FeedInvitation* invitation,
    const HashT* destination_feed_id, uint64_t now
);

