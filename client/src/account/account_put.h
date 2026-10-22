/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#pragma once

#include "account/account.h"
#include "sz_client/client.h"

// Snapshot updated fields, retain the logged-in password envelope, and queue a signed blob PUT.
// Signing seed and data_key must match the logged-in account; this is not key rotation.
// The caller may release header after return. Live account state is unchanged.
// Use blob_put_on_complete() to observe storage acknowledgement and apply state on success.
// Starting queues work only; failure leaves no owned buffer with the uploader.
int account_header_put(struct Client* cli, const AccountHeader* header, ContextID* id);
