/*
 * Copyright (c) 2026 Jolsho
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "sz_node/actor.h"
#include "sz_node/p2p.h"
#include "manager.h"
#include <arpa/inet.h>
#include <memory>
#include "sz_common/crypto.h"
#include <sodium.h>
#include "sz_node/utils/identity.h"
#include <sys/epoll.h>
#include "sz_node/utils/path.hpp"

static void* start(void* p) {
    ((P2P*)p)->poll_loop();
    delete (P2P*)p;
    return NULL;
};

ActorThread* start_p2p(Actor* actor, P2PConfig* conf) {
    if (!actor || !conf) {
        return nullptr;
    }
    auto peer = std::make_unique<P2P>(actor, conf);
    if (peer->start_server() < 0) {
        return nullptr;
    }
    peer->citizens_.load(cpy_apnd(PATHS.data_dir, "/p2p/citizens"));

    auto thread = std::make_unique<ActorThread>();
    if (pthread_create(&thread->t, nullptr, start, peer.get()) != 0) {
        return nullptr;
    }
    peer.release();
    return thread.release();
}

int P2P::start_server() {
    if (!chans_ || !logr_ || !in_msgs_ || !free_out_msgs_ || !events_ || sodium_init() < 0) {
        return -1;
    }
    if (conf_.identity) {
        keys_ = *conf_.identity;
        conf_.identity = nullptr;
    } else if (!load_node_identity(keys_, cpy_apnd(PATHS.config_dir, "/keys").c_str())) {
        log_msg(logr_, "INVALID OR UNWRITABLE SIGNING KEY FILE", -1, 0);
        return -1;
    }

    listen_fd_ = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);

    if (listen_fd_ < 0) {
        return -1;
    }

    int opt = 1;
    int r = setsockopt(listen_fd_, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    if (r < 0) {
        log_msg(logr_, "SOCKET OPT FAILED", r, 0);
        return r;
    }

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(conf_.port);
    if (conf_.ip == nullptr) {
        addr.sin_addr.s_addr = INADDR_ANY;
    } else {
        r = inet_pton(AF_INET, conf_.ip, &addr.sin_addr);
        if (r != 1) {
            log_msg(logr_, "INVALID IP", r, 0);
            return -1;
        }
    }

    r = bind(listen_fd_, (sockaddr*)&addr, sizeof(addr));
    if (r < 0) {
        log_msg(logr_, "BIND FAILED", r, 0);
        return r;
    }

    r = listen(listen_fd_, SOMAXCONN);
    if (r < 0) {
        log_msg(logr_, "LISTEN FAILED", r, 0);
        return r;
    }
    
    EpollEvent ev{};
    ev.events = EPOLLIN;
    ev.fd = listen_fd_;
    r = ctl_epoll(chans_, &ev, EPOLL_CTL_ADD);
    if (r < 0) {
        log_msg(logr_, "EPOLL ADDING FAILED", r, 0);
        return r;
    }
    return 0;
}

P2P::~P2P() {
    for (auto& conn : connections_) {
        remove_socket(conn.id_);
        for (const auto& packet : conn.direct_packets_) {
            put_buff(buffers_, packet.msg.data);
        }
    }
    if (listen_fd_ >= 0) {
        close(listen_fd_);
    }

    if (logr_) {
        for (size_t i = 0; i < logr_->full_size_; ++i) {
            put_buff(buffers_, logr_->full_[i].data);
        }
        put_buff(buffers_, logr_->l_.data);
        free(logr_->full_);
        free(logr_);
    }
    delete_event_buffer(events_);
    delete_msg_buffer(in_msgs_);
    delete_msg_buffer(free_out_msgs_);
    delete_buffer_store(buffers_);
    sodium_memzero(&keys_, sizeof(keys_));
}
