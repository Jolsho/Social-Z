/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#pragma once
#include <string_view>

struct HttpConnection;

namespace http_response {

inline constexpr std::string_view OK =
    "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 3\r\n\r\nok\n";
inline constexpr std::string_view NO_CONTENT =
    "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n";
inline constexpr std::string_view NOT_FOUND =
    "HTTP/1.1 404 Not Found\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";
inline constexpr std::string_view BAD_REQUEST =
    "HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";
inline constexpr std::string_view FORBIDDEN =
    "HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";
inline constexpr std::string_view TOO_LARGE =
    "HTTP/1.1 413 Content Too Large\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";
inline constexpr std::string_view FAILED =
    "HTTP/1.1 500 Internal Server Error\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";

}

bool has_http_output(const HttpConnection& connection);
// False means the response finished or the socket failed.
bool write_http_response(HttpConnection& connection);
