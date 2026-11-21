/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#pragma once
#include <cstddef>
#include <sys/types.h>

struct HttpConnection;

// Positive counts are progress, -1 means retry, and zero closes the socket.
ssize_t read_http_socket(HttpConnection& connection, size_t size);
ssize_t write_http_socket(HttpConnection& connection, const void* bytes, size_t size);
bool can_send_http_file(const HttpConnection& connection);
ssize_t send_http_file(HttpConnection& connection);
bool shutdown_http_socket(HttpConnection& connection);
void close_http_socket(HttpConnection& connection);
