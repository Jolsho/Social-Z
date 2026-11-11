/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "manager.h"
#include "sz_node/utils/path.hpp"
#include "sz_node/utils/shutdown.h"
#include <filesystem>
#include <memory>

static void* start(void* context) {
    std::unique_ptr<FS> fs(static_cast<FS*>(context));
    fs->poll_loop();
    return nullptr;
}

ActorThread* start_fs(Actor* actor, FSConfig* conf) {
    if (!actor || !conf || actor->events_size < 2 || conf->msgs_cap == 1 ||
        (conf->local_owner_count && !conf->local_owners)) {
        return nullptr;
    }
    try {
        auto fs = std::make_unique<FS>(actor, conf);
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

FS::FS(Actor* chans, FSConfig* conf) :
    allotted_space(conf->allotted_space),
    fs_root_(cpy_apnd(conf->data_dir ? std::filesystem::path(conf->data_dir) : PATHS.data_dir,
                     "/fs/f_tree")),
    chans_(chans),
    blob_session_cap_(conf->concurrent_sessions)
{
    std::string database = cpy_apnd(
        conf->data_dir ? std::filesystem::path(conf->data_dir) : PATHS.data_dir, "/fs/lmdb"
    );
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
    for (size_t i = 0; i < conf->local_owner_count; i++) {
        locals_.insert(conf->local_owners[i]);
    }
    if (!open_blob_store()) {
        return;
    }

    size_t cap = conf->msgs_cap ? conf->msgs_cap : chans_->events_size;
    buffers_ = new_buffer_store(nullptr);
    db_ = new_lmdb(database.c_str(), conf->map_size);
    in_msgs_ = new_msg_buffer(cap);
    free_out_msgs_ = new_msg_buffer(cap);
    events_ = new_event_buffer(chans_->events_size);
}

FS::~FS() {
    blob_sessions_.clear();
    if (blob_dir_ >= 0) {
        close(blob_dir_);
    }
    for (const auto& [hash, file] : open_files_) {
        close(file.fd);
    }
    delete_event_buffer(events_);
    delete_msg_buffer(in_msgs_);
    delete_msg_buffer(free_out_msgs_);
    close_lmdb(db_);
    delete_buffer_store(buffers_);
}

void FS::poll_loop() {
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
        expire_blobs();

        time_t now = time(nullptr);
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
    }
}
