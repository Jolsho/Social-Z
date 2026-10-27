/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#pragma once

#include "sz_common/codec.h"
#include "sz_client/client.h"
#include "feed/invitation.h"

// Prepare Bob's reply for an existing local destination feed and current contact Alice.
// Derive peer keys, verify/decrypt her invitation, and match its CONTACT hash to our received permission.
// now is fresh caller-supplied UTC seconds. No allocation, I/O, or retained input pointers.
// CLIENT_DENIED means expiry, a stale contact binding, or a missing contact/destination feed.
// CLIENT_ERR means invalid input/crypto. A failure leaves out unchanged; keep it outside live client data.
// Then pass the resulting permission to feed_permission_register(); retain it for retries and delivery.
// Offer the unchanged invitation and permission only after registration succeeds and expiry is rechecked.
int feed_invitation_reply_prepare(
    struct Client* cli, Perm* out, const FeedInvitation* invitation,
    const HashT* destination_feed_id, uint64_t now
);

struct FeedPermissionRegistration;
typedef void (*FeedPermissionCallback)(
    struct Client* cli, struct FeedPermissionRegistration* registration, int result, void* context
);

typedef struct FeedPermissionRegistration {
    HashT hash; // The issued permission retained in the peer's contact for later revocation.
    ContextID request; // Current save or registration request; zero when idle.
    bool saving; // Save the contact first, then register the same hash.
    FeedPermissionCallback ready;
    void* context;
} FeedPermissionRegistration;

// Register our signed FEED permission for an existing contact, after validating its invitation/routing.
// Start with zeroed caller-owned state; keep it stable through the callback. Input is not retained.
// Persist the issued hash in that contact before registering it. Live contacts change only after STORED.
// ready reports CLIENT_PARSE_DONE only after registration is acknowledged; only then offer the permission.
// The caller retains the full permission and invitation; this operation stores only its revocation hash.
// Serialize contact-page saves and contact relationship/membership changes until completion.
// Cancel registration->request through client_cancel_request(); cancellation also reports completion.
// Retry with the unchanged permission: an already saved hash skips the contact PUT.
// Failed/uncertain registration retains the saved hash for revocation, including across restarts.
// Recheck invitation expiry before offering the reply. Immediate errors queue no callback.
int feed_permission_register(
    struct Client* cli, FeedPermissionRegistration* registration, const Perm* permission,
    FeedPermissionCallback ready, void* context
);
