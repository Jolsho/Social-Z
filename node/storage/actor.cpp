/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "storage_actor.h"
#include "vouchers.h"
#include "sz_node/utils/path.hpp"
#include "sz_node/utils/shutdown.h"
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

StorageActor::StorageActor(Actor* chans, FSConfig* conf) :
    allotted_space(conf->allotted_space),
    fs_root_(cpy_apnd(conf->data_dir ? std::filesystem::path(conf->data_dir) : PATHS.data_dir,
                     "/fs/f_tree")),
    chans_(chans)
{
    const auto data_dir = conf->data_dir ? std::filesystem::path(conf->data_dir) : PATHS.data_dir;
    std::string database = cpy_apnd(data_dir, "/fs/lmdb");
    std::error_code error;
    std::filesystem::create_directories(fs_root_ + "/tmp", error);
    if (error) {
        return;
    }
    std::filesystem::create_directories(database, error);
    if (error) {
        return;
    }

    path_.reserve(fs_root_.size() + HASH_SIZE * 2);
    open_files_.reserve(conf->concurrent_sessions);
    sessions_.reserve(conf->concurrent_sessions);
    if (!load_accounts(locals_, data_dir) ||
        !open_blob_store(blobs_, fs_root_ + "/blobs",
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
    for (const auto& [hash, file] : open_files_) {
        close(file.fd);
    }
    delete_event_buffer(events_);
    delete_msg_buffer(in_msgs_);
    delete_msg_buffer(free_out_msgs_);
    close_lmdb(db_);
    delete_buffer_store(buffers_);
}

void StorageActor::poll_loop() {
    time_t last_inbox_sweep = -1;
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
        expire_blobs(blobs_, buffers_);

        time_t now = time(nullptr);
        if (now >= 0 && now != last_inbox_sweep) {
            expire_inbox_blocks(inbox_, buffers_, now);
            last_inbox_sweep = now;
        }
        while (!pending_perms_.empty() && pending_perms_.front().expires <= now) {
            pending_perms_.pop_front();
        }
        while (!session_expires_.empty() && std::get<0>(session_expires_.top()) < now) {
            auto [expiration, id] = session_expires_.top();
            auto it = sessions_.find(id);
            if (it != sessions_.end()) {
                Session& s = it->second;
                close(s.file->fd);
                std::string path = derive_path(s.file->hash);
                open_files_.erase(s.file->hash);
                remove(path.c_str());
                sessions_.erase(it);
            }
            session_expires_.pop();
        }

        handle_outbound();
        update_actor(chans_, &in_msgs_->cursor_, &free_out_msgs_->cursor_);
        // The network actor can send the current chunk while FS fills the spare.
        prefetch_blob_reads(blobs_, buffers_);
    }
}
