/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#pragma once
#include "blob_store.h"

BlobReply handle_voucher_batch(LMDB* db, const LocalAccounts& accounts, BufferStore* buffers, const Msg& msg);
BlobReply queue_inbox_message(LMDB* db, const LocalAccounts& accounts, BufferStore* buffers, const Msg& msg);
BlobReply pull_outbox(LMDB* db, const LocalAccounts& accounts, BufferStore* buffers, const Msg& msg);
BlobReply update_outbox(LMDB* db, const Msg& msg);
int cancel_outbox_vouchers(LMDB* db, const Key& owner, const Key& source_peer, const HashT& label);
