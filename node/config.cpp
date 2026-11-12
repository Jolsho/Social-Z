/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "config.h"
#include <charconv>
#include <cstdio>
#include <fstream>
#include <sodium.h>
#include <string_view>

static std::string_view trim(std::string_view value) {
    constexpr std::string_view whitespace = " \t\r";
    size_t first = value.find_first_not_of(whitespace);
    if (first == std::string_view::npos) {
        return {};
    }
    return value.substr(first, value.find_last_not_of(whitespace) - first + 1);
}

static bool read_byte_limit(std::string_view value, uint64_t& limit) {
    if (limit || value.empty()) {
        return false;
    }
    const char* end = value.data() + value.size();
    auto result = std::from_chars(value.data(), end, limit);
    return result.ec == std::errc{} && result.ptr == end && limit;
}

bool load_node_config(const char* path, NodeConfig& config) {
    std::ifstream file(path);
    if (!file) {
        std::fprintf(stderr, "Could not open node config %s\n", path);
        return false;
    }

    bool has_port = false;
    bool has_owner = false;
    uint64_t disk_quota = 0;
    uint64_t max_put_bytes = 0;
    size_t line_number = 0;
    for (std::string line; std::getline(file, line);) {
        line_number++;
        std::string_view text = trim(line);
        if (text.empty() || text.front() == '#') {
            continue;
        }

        size_t equal = text.find('=');
        if (equal != std::string_view::npos) {
            auto key = trim(text.substr(0, equal));
            auto value = trim(text.substr(equal + 1));
            if (key == "http_port" && !has_port && !value.empty()) {
                auto end = value.data() + value.size();
                auto port = std::from_chars(value.data(), end, config.http_port);
                if (port.ec == std::errc{} && port.ptr == end) {
                    has_port = true;
                    continue;
                }
            } else if (key == "data_dir" && config.data_dir.empty() && !value.empty()) {
                config.data_dir = value;
                continue;
            } else if (key == "owner_public_key" && !has_owner && value.size() == 2 * KEY_SIZE &&
                       sodium_hex2bin(config.owner.b, KEY_SIZE, value.data(), value.size(),
                                      nullptr, nullptr, nullptr) == 0) {
                has_owner = true;
                continue;
            } else if (key == "disk_quota_bytes" && read_byte_limit(value, disk_quota)) {
                continue;
            } else if (key == "max_put_bytes" && read_byte_limit(value, max_put_bytes)) {
                continue;
            }
        }

        std::fprintf(stderr, "%s:%zu: invalid or duplicate config entry\n", path, line_number);
        return false;
    }
    if (file.bad() || !has_port || !has_owner || config.data_dir.empty()) {
        std::fprintf(stderr, "%s: expected http_port, data_dir, and owner_public_key\n", path);
        return false;
    }

#ifdef SZ_NODE_HTTP
    config.http_enabled = true;
    config.fs = FSConfig{
        .msgs_cap = 64, .map_size = 16 * 1024 * 1024,
        .concurrent_sessions = 16, .allotted_space = disk_quota ? disk_quota : 512 * 1024 * 1024,
        .data_dir = config.data_dir.c_str(), .local_owners = &config.owner, .local_owner_count = 1,
        .max_put_bytes = max_put_bytes,
    };
    return true;
#else
    std::fprintf(stderr, "Build socialz with -DHTTP=ON to use http_port\n");
    return false;
#endif
}
