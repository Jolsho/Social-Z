/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#pragma once

#include "contacts/contacts.h"
#include "sz_client/client.h"

typedef enum ContactExchangePhase {
    CONTACT_EXCHANGE_EMPTY,
    CONTACT_EXCHANGE_PREPARED, // Permission retained for retry after uncertain registration failure.
    CONTACT_EXCHANGE_PERSISTING, // Save the full outgoing permission before registering its hash.
    CONTACT_EXCHANGE_REGISTERING,
    CONTACT_EXCHANGE_READY, // Registration acknowledged; permission may now be shown as a QR.
    CONTACT_EXCHANGE_SAVING,
    CONTACT_EXCHANGE_CLEANING, // Contact is stored; removing its pending record is best effort.
    CONTACT_EXCHANGE_COMPLETE,
} ContactExchangePhase;

struct ContactExchange;
typedef void (*ContactExchangeCallback)(
    struct Client* cli, struct ContactExchange* exchange, int result, void* context
);

typedef struct ContactExchange {
    Perm permission; // Our permission for the peer, generated once and preserved across retries.
    ContactExchangePhase phase;
    ContextID request; // Cancel through client_cancel_request(); zero between asynchronous steps.
    ContactExchangeCallback ready;
    void* context;
} ContactExchange;

// Start with zeroed, caller-owned state; keep its address stable through pending callbacks.
// Peer identity comes from the user's QR exchange. Register before displaying this permission.
// Keep the generated permission unchanged throughout the exchange.
// Retry PREPARED state with the same peer; reuses the same permission and registered hash.
// A fresh exchange also resumes that peer's permission from the pending list loaded during login.
// ready reports registration result, with phase READY or PREPARED and request cleared.
int contact_exchange_begin(
    struct Client* cli, ContactExchange* exchange, const Key* peer,
    ContactExchangeCallback ready, void* context
);

// Accept a QR-scanned CONTACT permission from that peer, addressed to our identity.
// Check kind, both identities, and signature, then save a new contact on the current page.
// Scanned permission and name are copied during the call; neither must survive return.
// ready reports save result, with phase COMPLETE or READY; failures retain registration for retry.
// Only QR-scanned input is supported here; peer-message admission/reply binding is separate work.
// Serialize contact-page saves and list membership changes until completion.
int contact_exchange_finish(
    struct Client* cli, ContactExchange* exchange, const Perm* scanned,
    const char* name, size_t name_size
);

// Immediate errors queue no callback. Keep registered permission state until exchanged or revoked.
// The client persists pending permissions; automatic expiry remains unfinished.
// Pending cleanup failure after contact storage does not undo a completed exchange.
