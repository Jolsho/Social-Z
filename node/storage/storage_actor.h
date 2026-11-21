/*
 * Copyright (c) 2026 Jolsho
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#pragma once
#include "sz_common/buffers.h"
#include "sz_node/fs.h"
#include "sz_node/utils/db.h"
#include "accounts.h"
#include "blob_store.h"
#include "inbox.h"

class StorageActor {
    Actor* chans_;
    BufferStore* buffers_ = nullptr;

    LocalAccounts locals_;
    LMDB* db_ = nullptr;

    BlobStore blobs_;
    InboxStore inbox_;

    MsgBuffer* free_out_msgs_ = nullptr;
    MsgBuffer* in_msgs_ = nullptr;
    EventBuffer* events_ = nullptr;

    void handle_internal_msgs();

public:
    StorageActor(Actor* chans, FSConfig* conf);
    ~StorageActor();
    bool ready() const {
        return db_ && buffers_ && in_msgs_ && free_out_msgs_ && events_ && blobs_.dir_fd >= 0;
    }
    void poll_loop();
};
