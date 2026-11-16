/*
 * Copyright (c) 2026 Jolsho
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "networker.h"
#include <cerrno>
#include <sodium.h>
#include <sys/epoll.h>
#include <unistd.h>

namespace peer {

Networker::Networker(const KeyPair& identity)
    : buffers_(new_buffer_store(nullptr)), identity_(identity)
{
    if (sodium_init() >= 0) {
        epoll_fd_ = epoll_create1(EPOLL_CLOEXEC);
    }
}

Networker::~Networker() {
    for (Connection& conn : connections_) {
        if (conn.fd >= 0) {
            close_connection(conn);
        }
    }
    if (epoll_fd_ >= 0) {
        close(epoll_fd_);
    }
    delete_buffer_store(buffers_);
    sodium_memzero(&identity_, sizeof(identity_));
}

bool Networker::ready(ConnID id) const {
    return id && id < connections_.size() && connections_[id].ready;
}

bool Networker::watch(Connection& conn, int op, bool writable) {
    uint32_t events = EPOLLIN;
    if (writable) {
        events |= EPOLLOUT;
    }
    epoll_event event{.events = events, .data = {.ptr = &conn}};
    return epoll_ctl(epoll_fd_, op, conn.fd, &event) == 0;
}

bool Networker::poll_once(int wait_ms) {
    epoll_event events[CONNECTION_CAP];
    int count = epoll_wait(epoll_fd_, events, CONNECTION_CAP, wait_ms);
    if (count < 0 && errno != EINTR) {
        return false;
    }

    const auto now = Clock::now();
    for (Connection& conn : connections_) {
        if (conn.fd < 0) {
            continue;
        }
        for (RequestContext& request : conn.requests) {
            if (request.handler != HandlerID::None && request.context && request.deadline <= now) {
                finish_request(request, RequestResult::TimedOut);
            }
        }
    }

    // Level-triggered readiness lets each socket advance one frame per direction per pass.
    for (int i = 0; i < count; ++i) {
        auto& conn = *static_cast<Connection*>(events[i].data.ptr);
        uint32_t flags = events[i].events;
        if ((flags & EPOLLERR) || ((flags & EPOLLIN) && !read_frame(conn)) ||
            ((flags & EPOLLOUT) && !write_frame(conn)) ||
            ((flags & EPOLLHUP) && !(flags & EPOLLIN))) {
            close_connection(conn);
        }
    }
    return true;
}

}
