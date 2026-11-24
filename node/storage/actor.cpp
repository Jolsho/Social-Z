/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "storage_actor.h"
#include "vouchers.h"
#include "sz_node/utils/path.hpp"
#include "sz_node/utils/shutdown.h"
#include <ctime>
#include <filesystem>
#include <memory>

static void* start(void* context) {
    std::unique_ptr<StorageActor> fs(static_cast<StorageActor*>(context));
    fs->poll_loop();
    return nullptr;
}

ActorThread* start_fs(Actor* actor, FSConfig* conf) {
    if (!actor || !conf || actor->events_size < 2 || conf->msgs_cap == 1) {
        return nullptr;
    }
    try {
        auto fs = std::make_unique<StorageActor>(actor, conf);
        if (!fs->ready()) {
            return nullptr;
        }
        auto thread = std::make_unique<ActorThread>();
        if (pthread_create(&thread->t, nullptr, start, fs.get()) != 0) {
            return nullptr;
        }
        fs.release();
        return thread.release();
    } catch (const std::exception&) {
        return nullptr;
    }
}

StorageActor::StorageActor(Actor* chans, FSConfig* conf) : chans_(chans) {
    const auto data_dir = conf->data_dir ? std::filesystem::path(conf->data_dir) : PATHS.data_dir;
    const auto database = data_dir / "fs/lmdb";
    const auto blob_root = data_dir / "fs/f_tree/blobs";
    std::error_code error;
    std::filesystem::create_directories(database, error);
    if (error) {
        return;
    }

    if (!load_accounts(locals_, data_dir) ||
        !open_blob_store(blobs_, blob_root.string(),
                         conf->concurrent_sessions, conf->allotted_space, conf->max_put_bytes)) {
        return;
    }

    blobs_.peer_key = conf->peer_key;

    size_t cap = conf->msgs_cap ? conf->msgs_cap : chans_->events_size;
    buffers_ = new_buffer_store(nullptr);
    db_ = new_lmdb(database.c_str(), conf->map_size);
    if (!db_ || number_existing_ready_vouchers(db_) != 0) {
        return;
    }
    inbox_ = {db_, conf->inbox_limits};
    in_msgs_ = new_msg_buffer(cap);
    free_out_msgs_ = new_msg_buffer(cap);
    events_ = new_event_buffer(chans_->events_size);
}

StorageActor::~StorageActor() {
    delete_event_buffer(events_);
    delete_msg_buffer(in_msgs_);
    delete_msg_buffer(free_out_msgs_);
    close_lmdb(db_);
    delete_buffer_store(buffers_);
}

void StorageActor::poll_loop() {
    time_t last_sweep = -1;
    while (!should_shutdown()) {
        poll_actor(chans_, events_, in_msgs_, free_out_msgs_, 200);
        if (events_->size < 0) {
            sz_shutdown();
            return;
        }
        if (should_shutdown()) {
            return;
        }

        handle_internal_msgs();
        expire_blobs(blobs_, buffers_, free_out_msgs_);

        time_t now = time(nullptr);
        if (now >= 0 && now != last_sweep) {
            expire_inbox_blocks(inbox_, buffers_, now);
            expire_voucher_receipts(db_, now);
            last_sweep = now;
        }
        update_actor(chans_, &in_msgs_->cursor_, &free_out_msgs_->cursor_);
        // The network actor can send the current chunk while FS fills the spare.
        prefetch_blob_reads(blobs_, buffers_);
    }
}
