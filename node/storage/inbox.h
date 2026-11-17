/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#pragma once

#include "blob_store.h"
#include "sz_common/inbox.h"
#include "sz_node/utils/db.h"

// Check delivery authorization and append in the same write transaction.
// The caller commits on success or aborts on error.
int append_inbox_record(LMDB* db, MDB_txn* txn, BufferStore* buffers, const Key& owner,
                        const InboxRecord& record, uint64_t now);
BlobReply get_inbox_page(LMDB* db, const LocalAccounts& accounts, BufferStore* buffers,
                         const Msg& msg);
