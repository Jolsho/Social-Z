/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "transport.h"
#include "connection.h"
#include <algorithm>
#include <cerrno>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <sys/sendfile.h>
#include <sys/socket.h>
#include <unistd.h>

static bool wait_for_tls(HttpConnection& connection, HttpIo operation, int result) {
    int error = SSL_get_error(connection.tls, result);
    if (error == SSL_ERROR_WANT_READ || error == SSL_ERROR_WANT_WRITE) {
        connection.tls_io = operation;
        connection.tls_wait = error == SSL_ERROR_WANT_READ ? READ_EVENTS : EPOLLOUT;
        return true;
    }
    return false;
}

static ssize_t socket_result(ssize_t result) {
    if (result >= 0) {
        return result;
    }
    return errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK ? -1 : 0;
}

ssize_t read_http_socket(HttpConnection& connection, size_t size) {
    char* bytes = connection.read_bytes.data();
    if (!connection.tls) {
        return socket_result(recv(connection.fd, bytes, size, 0));
    }

    // A pending TLS operation retains its arguments until OpenSSL completes it.
    if (!connection.tls_wait) {
        connection.read_size = size;
    }
    ERR_clear_error();
    size_t received;
    int result = SSL_read_ex(connection.tls, bytes, connection.read_size, &received);
    if (result == 1) {
        connection.tls_wait = 0;
        return static_cast<ssize_t>(received);
    }
    return wait_for_tls(connection, HttpIo::Read, result) ? -1 : 0;
}

ssize_t write_http_socket(HttpConnection& connection, const void* bytes, size_t size) {
    if (!connection.tls) {
        return socket_result(send(connection.fd, bytes, size, MSG_NOSIGNAL));
    }

    ERR_clear_error();
    size_t sent;
    int result = SSL_write_ex(connection.tls, bytes, size, &sent);
    if (result == 1) {
        connection.tls_wait = 0;
        return static_cast<ssize_t>(sent);
    }
    return wait_for_tls(connection, HttpIo::Write, result) ? -1 : 0;
}

bool can_send_http_file(const HttpConnection& connection) {
    return !connection.tls || BIO_get_ktls_send(SSL_get_wbio(connection.tls));
}

ssize_t send_http_file(HttpConnection& connection) {
    size_t size = std::min<uint64_t>(connection.static_remaining, 64 * 1024);
    off_t offset = connection.static_offset;
    if (!connection.tls) {
        return socket_result(sendfile(connection.fd, connection.static_file, &offset, size));
    }

    ERR_clear_error();
    ssize_t sent = SSL_sendfile(connection.tls, connection.static_file, offset, size, 0);
    if (sent >= 0) {
        connection.tls_wait = 0;
        return sent;
    }
    return wait_for_tls(connection, HttpIo::Write, static_cast<int>(sent)) ? -1 : 0;
}

bool shutdown_http_socket(HttpConnection& connection) {
    if (!connection.tls) {
        return false;
    }

    // The HTTP body is complete. Send close_notify without waiting for the peer's alert.
    ERR_clear_error();
    int result = SSL_shutdown(connection.tls);
    return result < 0 && wait_for_tls(connection, HttpIo::Shutdown, result);
}

void close_http_socket(HttpConnection& connection) {
    SSL_free(connection.tls);
    connection.tls = nullptr;
    if (connection.fd >= 0) {
        close(connection.fd);
        connection.fd = -1;
    }
    if (connection.static_file >= 0) {
        close(connection.static_file);
        connection.static_file = -1;
    }
}
