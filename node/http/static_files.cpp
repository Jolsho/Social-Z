/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "static_files.h"
#include "connection.h"
#include "response.h"
#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <string>
#include <sys/stat.h>
#include <unistd.h>

static int hex_digit(char digit) {
    if (digit >= '0' && digit <= '9') {
        return digit - '0';
    }
    digit |= 0x20;
    return digit >= 'a' && digit <= 'f' ? digit - 'a' + 10 : -1;
}

static bool decode_path(std::string_view target, std::string& path) {
    if (target.empty() || target.front() != '/') {
        return false;
    }
    for (size_t i = 1; i < target.size(); ++i) {
        unsigned char byte = target[i];
        if (byte == '%') {
            if (target.size() - i < 3) {
                return false;
            }
            int hi = hex_digit(target[++i]);
            int lo = hex_digit(target[++i]);
            if (hi < 0 || lo < 0) {
                return false;
            }
            byte = static_cast<unsigned char>(hi * 16 + lo);
            if (byte == '/') {
                return false;
            }
        }
        if (byte < 0x20 || byte == 0x7f || byte == '\\') {
            return false;
        }
        path.push_back(static_cast<char>(byte));
    }
    if (path.empty() || path.back() == '/') {
        path += "index.html";
    }
    return true;
}

static int open_site_file(int root, char* path) {
    int directory = root;
    int file = -1;
    for (char* part = path; *part && *part != '.'; ) {
        char* slash = std::strchr(part, '/');
        if (slash) {
            *slash = '\0';
        }

        // Open each component relative to the last directory. No symlink can escape the root.
        int flags = O_RDONLY | O_CLOEXEC | O_NOFOLLOW | (slash ? O_DIRECTORY : O_NONBLOCK);
        file = openat(directory, part, flags);
        if (directory != root) {
            close(directory);
        }
        if (!slash || file < 0) {
            return file;
        }
        directory = file;
        part = slash + 1;
    }

    if (directory != root) {
        close(directory);
    }
    return -1;
}

static const char* content_type(std::string_view path) {
    struct Type { std::string_view suffix; const char* name; };
    constexpr Type types[] = {
        {".html", "text/html; charset=utf-8"}, {".css", "text/css; charset=utf-8"},
        {".js", "text/javascript; charset=utf-8"}, {".mjs", "text/javascript; charset=utf-8"},
        {".json", "application/json"}, {".wasm", "application/wasm"},
        {".svg", "image/svg+xml"}, {".png", "image/png"}, {".jpg", "image/jpeg"},
        {".jpeg", "image/jpeg"}, {".webp", "image/webp"}, {".ico", "image/x-icon"},
        {".woff", "font/woff"}, {".woff2", "font/woff2"},
        {".avif", "image/avif"}, {".mp4", "video/mp4"}, {".txt", "text/plain; charset=utf-8"},
    };
    for (const auto& type : types) {
        if (path.ends_with(type.suffix)) {
            return type.name;
        }
    }
    return "application/octet-stream";
}

void serve_static_file(HttpConnection& connection, std::string_view target, bool head) {
    std::string path;
    if (!decode_path(target.substr(0, target.find('?')), path)) {
        connection.response = http_response::NOT_FOUND;
        return;
    }

    const char* type = content_type(path);
    int file = open_site_file(connection.site_root, path.data());
    struct stat info;
    if (file < 0 || fstat(file, &info) != 0 || !S_ISREG(info.st_mode) || info.st_size < 0) {
        if (file >= 0) {
            close(file);
        }
        connection.response = http_response::NOT_FOUND;
        return;
    }

    auto& header = connection.response_bytes;
    int length = std::snprintf(header.data(), header.size(),
        "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: %s\r\n"
        "X-Content-Type-Options: nosniff\r\nContent-Length: %llu\r\n\r\n",
        type, static_cast<unsigned long long>(info.st_size));
    if (length < 0 || static_cast<size_t>(length) >= header.size()) {
        close(file);
        connection.response = http_response::FAILED;
        return;
    }
    connection.response = {header.data(), static_cast<size_t>(length)};
    if (head || !info.st_size) {
        close(file);
    } else {
        connection.static_file = file;
        connection.static_remaining = info.st_size;
    }
}

bool read_static_chunk(HttpConnection& connection) {
    Vec*& chunk = connection.download_chunk;
    if (!chunk) {
        chunk = grab_buff(connection.buffers, BUFF_8K);
        if (!chunk) {
            return false;
        }
    }

    size_t size = std::min<uint64_t>(chunk->cap, connection.static_remaining);
    ssize_t n;
    do {
        n = read(connection.static_file, chunk->b, size);
    } while (n < 0 && errno == EINTR);
    if (n <= 0) {
        return false;
    }
    chunk->c = chunk->b;
    chunk->len = n;
    connection.static_remaining -= n;
    return true;
}
