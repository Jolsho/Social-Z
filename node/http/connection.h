/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#pragma once
#include "request.h"
#include "sz_common/buffers.h"
#include <chrono>
#include <string_view>
#include <sys/epoll.h>

using Clock = std::chrono::steady_clock;
static constexpr uint32_t READ_EVENTS = EPOLLIN | EPOLLRDHUP;
static constexpr auto CONNECTION_TIMEOUT = std::chrono::seconds(10);

struct HttpConnection {
    int fd = -1;
    uint32_t events = READ_EVENTS;
    llhttp_t parser{};
    std::array<char, 7> target;
    size_t target_size = 0;
    size_t received = 0;
    bool headers_done = false;
    bool request_done = false;
    bool is_blob = false;
    BufferStore* buffers = nullptr;
    BlobRequestState blob;
    Vec* download_chunk = nullptr;
    bool download_started = false;
    bool download_final = false;
    std::array<char, 128 + ACCOUNT_RESPONSE_SIZE> response_bytes;
    std::string_view response;
    Clock::time_point deadline = Clock::now() + CONNECTION_TIMEOUT;
};
