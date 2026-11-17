/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#pragma once
#include "sz_common/requests/requests.h"
#include "sz_common/vec.h"
#include <array>
#include <llhttp.h>

struct BlobRequestState {
    std::array<uint8_t, BLOB_PUT_REQUEST_SIZE> header;
    size_t header_size = 0;
    size_t header_limit = REQUEST_HEADER_SIZE;
    RequestKind kind{};
    uint64_t remaining = 0;
    Vec* upload_buffer = nullptr;
    bool started = false;
    bool ended = false; // FS rejected the request or the final operation has been sent.
    bool in_flight = false;
    bool waiting_reply = false;
    bool got_reply = false;
};

struct HttpConnection;

bool is_http_batch_request(RequestKind kind);
void init_http_request_settings(llhttp_settings_t& settings);
bool read_http_request(HttpConnection& connection);
