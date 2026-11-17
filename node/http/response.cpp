/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "response.h"
#include "connection.h"
#include <cerrno>
#include <sys/socket.h>

bool has_http_output(const HttpConnection& connection) {
    return !connection.response.empty() ||
        (connection.download_chunk && vec_remaining(connection.download_chunk));
}

bool write_http_response(HttpConnection& connection) {
    auto& response = connection.response;
    Vec* chunk = connection.download_chunk;
    bool header = !response.empty();
    const void* bytes = header ? static_cast<const void*>(response.data()) : chunk->c;
    size_t size = header ? response.size() : vec_remaining(chunk);
    ssize_t n = send(connection.fd, bytes, size, MSG_NOSIGNAL);
    if (n <= 0) {
        return n < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK);
    }
    if (header) {
        response.remove_prefix(n);
    } else {
        chunk->c += n;
    }
    connection.deadline = Clock::now() + CONNECTION_TIMEOUT;
    return has_http_output(connection) || (connection.download_started && !connection.download_final);
}
