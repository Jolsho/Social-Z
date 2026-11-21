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
#include <sys/types.h>
#include <openssl/types.h>

using Clock = std::chrono::steady_clock;
static constexpr uint32_t READ_EVENTS = EPOLLIN | EPOLLRDHUP;
static constexpr auto CONNECTION_TIMEOUT = std::chrono::seconds(10);

enum class HttpIo { Read, Write, Shutdown };

struct HttpConnection {
    int fd = -1;
    uint32_t events = READ_EVENTS;
    SSL* tls = nullptr;
    HttpIo tls_io = HttpIo::Read;
    uint32_t tls_wait = 0;
    std::array<char, 4096> read_bytes;
    size_t read_size = 0;
    llhttp_t parser{};
    std::array<char, 4096> target;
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
    int site_root = -1; // Borrowed from the server.
    int static_file = -1;
    off_t static_offset = 0;
    uint64_t static_remaining = 0; // Bytes still in the file, excluding any buffered chunk.
    std::array<char, 128 + ACCOUNT_RESPONSE_SIZE> response_bytes;
    std::string_view response;
    Clock::time_point deadline = Clock::now() + CONNECTION_TIMEOUT;
};
