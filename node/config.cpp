/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "config.h"
#include <charconv>
#include <cstdio>
#include <cstring>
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
            } else if (key == "disk_quota_bytes" && read_byte_limit(value, disk_quota)) {
                continue;
            } else if (key == "max_put_bytes" && read_byte_limit(value, max_put_bytes)) {
                continue;
            } else if (key == "offers_per_turn" && !config.offers_per_turn && !value.empty()) {
                const char* end = value.data() + value.size();
                auto limit = std::from_chars(value.data(), end, config.offers_per_turn);
                if (limit.ec == std::errc{} && limit.ptr == end && config.offers_per_turn) {
                    continue;
                }
            }
        }

        std::fprintf(stderr, "%s:%zu: invalid or duplicate config entry\n", path, line_number);
        return false;
    }
    if (file.bad() || config.data_dir.empty()) {
        std::fprintf(stderr, "%s: expected data_dir\n", path);
        return false;
    }

#ifndef SZ_NODE_HTTP
    if (has_port) {
        std::fprintf(stderr, "Build socialz with -DHTTP=ON to use http_port\n");
        return false;
    }
#endif
    config.http_enabled = has_port;
    config.fs = FSConfig{
        .msgs_cap = 64, .map_size = 16 * 1024 * 1024,
        .concurrent_sessions = 16, .allotted_space = disk_quota ? disk_quota : 512 * 1024 * 1024,
        .data_dir = config.data_dir.c_str(),
        .max_put_bytes = max_put_bytes,
    };
    return true;
}

int enroll_configured_account(const char* path, const char* username, const char* public_key) {
    NodeConfig config;
    if (!load_node_config(path, config)) {
        return 1;
    }

    Key key;
    if (std::strlen(public_key) != 2 * KEY_SIZE ||
        sodium_hex2bin(key.b, KEY_SIZE, public_key, 2 * KEY_SIZE, nullptr, nullptr, nullptr) != 0) {
        std::fprintf(stderr, "Expected a hex-encoded account public key\n");
        return 1;
    }

    auto result = fs_enroll_account(config.fs.data_dir, username, &key);
    if (result == FS_ACCOUNT_ENROLLED) {
        return 0;
    }
    std::fprintf(stderr, "%s\n", result == FS_ACCOUNT_EXISTS
                 ? "The username or account public key is already enrolled"
                 : "Could not enroll the account");
    return 1;
}
