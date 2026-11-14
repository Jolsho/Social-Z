/*
 * Copyright (c) 2026 Jolsho
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#pragma once
#include <queue>
#include <sodium/utils.h>
#include "sz_common/buffers.h"
#include "sz_node/fs.h"
#include "sz_node/utils/db.h"
#include "accounts.h"
#include "blob_store.h"
#include "fs_types.h"
#include <cstdio>
#include <deque>
#include <string>
#include <unistd.h>
#include <unordered_map>
#include "sz_node/utils/error.h"
#include "sz_node/utils/time.h"

std::array<uint8_t, 1 + HASH_SIZE> permission_registry_key(const Key& owner, const HashT& hash);

class FS {
private:

    size_t                      total_fs_size = 0;
    uint64_t                    allotted_space = 0;

    const std::string           fs_root_;
    static constexpr size_t     PATH_PARTS = 4;
    std::string                 path_;
    std::string                 tmp_path_;
    Actor*                      chans_;
    BufferStore*                buffers_ = nullptr;

    LocalAccounts               locals_;
    LMDB*                       db_ = nullptr;

    BlobStore                   blobs_;

    std::unordered_map<HashT, FileHandle, HashFileHash>     open_files_;
    std::unordered_map<SessionID, Session, HashSessionID>   sessions_;
    std::priority_queue<std::tuple<time_t, SessionID>>       session_expires_;
    std::deque<Session>                                     outbound_;

    std::deque<PendingPermBucket>  pending_perms_;

    MsgBuffer*  free_out_msgs_ = nullptr;
    MsgBuffer*  in_msgs_ = nullptr;
    EventBuffer* events_ = nullptr;

    void voucher        (const Msg* msg, Error& e);
    void redeem_remote  (const Msg* msg, Error& e);
    void reward         (const Msg* msg, Error& e);
    void give_remote    (const Msg* msg, Error& e);
    void settle_remote  (const Msg* msg, Error& e);
    void ask_remote     (const Msg* msg, Error& e);
    void revoke_remote  (const Msg* msg, Error& e);

    void redeem_local   (const Msg* msg, Error& e);
    void give_local     (const Msg* msg, Error& e);
    void settle_local   (const Msg* msg, Error& e);
    void ask_local      (const Msg* msg, Error& e);
    void revoke_local   (const Msg* msg, Error& e);

    std::string tmp_path(SessionID& id) {
        std::string tmp(fs_root_);
        tmp.append("tmp/");
        const size_t b64_len = sodium_base64_encoded_len(SID_SZ, sodium_base64_VARIANT_ORIGINAL);
        char id_str[b64_len];
        sodium_bin2base64(id_str, b64_len, id.data(), HASH_SIZE, sodium_base64_VARIANT_ORIGINAL);
        tmp.append(id_str);
        return tmp;
    }

    std::string& derive_path(HashT &file_hash) {
        path_.resize(fs_root_.size());

        const size_t b64_len = sodium_base64_encoded_len(HASH_SIZE, sodium_base64_VARIANT_ORIGINAL);
        char hash[b64_len];
        sodium_bin2base64(hash, b64_len, file_hash.b, HASH_SIZE, sodium_base64_VARIANT_ORIGINAL);

        const size_t p_size {b64_len/PATH_PARTS};
        for (int i {0}; i < PATH_PARTS; i++) {
            path_.push_back('/');
            path_.append(hash + (i * p_size), p_size);
        }
        return path_;
    }

    bool handle_err(Error  e, Actors too) {
        Msg* m = consume_msg(free_out_msgs_);
        if (!m) {
            return false;
        }
        Vec* data = grab_buff(buffers_, error_size(&e));
        if (!data) {
            unconsume_msg(free_out_msgs_);
            return false;
        }
        *m = Msg{.from = ACTOR_FS, .priority = PRIORITY_CRIT, .data = data};
        if (marshal_error(&e, m, too) != 0) {
            put_buff(buffers_, data);
            m->data = nullptr;
            unconsume_msg(free_out_msgs_);
            return false;
        }
        return true;
    }

    void new_pending_perm(HashT& h) {
        time_t tomo = next_midnight();
        if (pending_perms_.back().expires == tomo) {
            pending_perms_.back().hashes.emplace_back(h);
        } else {
            auto& pps = pending_perms_.emplace_back();
            pps.expires = tomo;
            pps.hashes.reserve(256);
            pps.hashes.emplace_back(h);
        }
    }
    
    void handle_outbound();
    void handle_internal_msgs();
    void handle_fs_path(Msg* msg);
    BlobReply handle_permission_batch(const Msg& msg);
    BlobReply handle_voucher_batch(const Msg& msg);
    BlobReply pull_outbox(const Msg& msg);
    BlobReply update_outbox(const Msg& msg);
    BlobReply admit_voucher_offer(const Msg& msg);

public:
    FS(Actor* chans, FSConfig* conf);
    ~FS();
    bool ready() const {
        return db_ && buffers_ && in_msgs_ && free_out_msgs_ && events_ && blobs_.dir_fd >= 0;
    }
    void poll_loop();
};
