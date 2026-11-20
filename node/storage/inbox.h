/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#pragma once

#include "blob_store.h"
#include "sz_common/inbox.h"
#include "sz_node/fs.h"
#include "sz_node/utils/db.h"

struct InboxStore {
    LMDB* db = nullptr;
    FSInboxLimits limits{};
};

// Check delivery authorization and append in the same write transaction.
// The caller commits on success or aborts on error. ENOSPC means the inbox quota was reached.
int append_inbox_record(const InboxStore& inbox, MDB_txn* txn, BufferStore* buffers,
                        const Key& owner, const InboxRecord& record, uint64_t now);
// Reclaim a bounded number of expired blocks per call.
int expire_inbox_blocks(const InboxStore& inbox, BufferStore* buffers, uint64_t now);
BlobReply admit_inbox_delivery(const InboxStore& inbox, const LocalAccounts& accounts,
                               BufferStore* buffers, const Msg& msg);
BlobReply get_inbox_page(const InboxStore& inbox, const LocalAccounts& accounts, BufferStore* buffers,
                         const Msg& msg);
