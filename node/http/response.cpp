/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "response.h"
#include "connection.h"
#include <cerrno>
#include <sys/socket.h>

bool write_http_response(HttpConnection& connection) {
    auto& response = connection.response;
    if (response.empty()) {
        uint64_t before = connection.download.sent;
        bool keep = write_blob_download(connection.fd, connection.download);
        if (connection.download.sent != before) {
            connection.deadline = Clock::now() + CONNECTION_TIMEOUT;
        }
        return keep;
    }

    ssize_t n = send(connection.fd, response.data(), response.size(), MSG_NOSIGNAL);
    if (n <= 0) {
        return n < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK);
    }
    response.remove_prefix(n);
    connection.deadline = Clock::now() + CONNECTION_TIMEOUT;
    return !response.empty() || connection.download.fd >= 0;
}
