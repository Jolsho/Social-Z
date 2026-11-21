/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "response.h"
#include "connection.h"
#include "static_files.h"
#include "transport.h"

bool has_http_output(const HttpConnection& connection) {
    return !connection.response.empty() ||
        (connection.download_chunk && vec_remaining(connection.download_chunk)) ||
        connection.static_remaining;
}

bool write_http_response(HttpConnection& connection) {
    auto& response = connection.response;
    ssize_t n;
    if (!response.empty()) {
        n = write_http_socket(connection, response.data(), response.size());
        if (n > 0) {
            response.remove_prefix(n);
        }
    } else if (connection.static_remaining && can_send_http_file(connection)) {
        n = send_http_file(connection);
        if (n > 0) {
            connection.static_offset += n;
            connection.static_remaining -= n;
        }
    } else {
        Vec*& chunk = connection.download_chunk;
        // HTTPS falls back to a pooled buffer when the connection uses OpenSSL record I/O.
        if (connection.static_remaining && (!chunk || !vec_remaining(chunk)) &&
            !read_static_chunk(connection)) {
            return false;
        }
        n = write_http_socket(connection, chunk->c, vec_remaining(chunk));
        if (n > 0) {
            chunk->c += n;
        }
    }
    if (n <= 0) {
        return n < 0;
    }
    connection.deadline = Clock::now() + CONNECTION_TIMEOUT;
    if (has_http_output(connection) || (connection.download_started && !connection.download_final)) {
        return true;
    }
    return shutdown_http_socket(connection);
}
