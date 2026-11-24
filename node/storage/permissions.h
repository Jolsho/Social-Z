/*
 * Copyright (c) 2026 Jolsho
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#pragma once

#include "blob_store.h"

struct LMDB;

std::array<uint8_t, 1 + HASH_SIZE> permission_registry_key(const Key& owner, const HashT& hash);
BlobReply handle_permission_batch(
    BlobStore& blobs, LMDB* db, const LocalAccounts& accounts, BufferStore* buffers, const Msg& msg);
