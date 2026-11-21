/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "config.h"
#include "sz_common/crypto.h"
#include <arpa/inet.h>
#include <charconv>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <sodium.h>
#include <sstream>
#include <string_view>

static std::string_view trim(std::string_view value) {
    constexpr std::string_view whitespace = " \t\r";
    size_t first = value.find_first_not_of(whitespace);
    if (first == std::string_view::npos) {
        return {};
    }
    return value.substr(first, value.find_last_not_of(whitespace) - first + 1);
}

template <typename T>
static bool read_number(std::string_view value, T& output) {
    if (value.empty()) {
        return false;
    }
    const char* end = value.data() + value.size();
    T parsed{};
    auto result = std::from_chars(value.data(), end, parsed);
    if (result.ec != std::errc{} || result.ptr != end) {
        return false;
    }
    output = parsed;
    return true;
}

static bool read_key(std::string_view hex, Key& key) {
    return hex.size() == 2 * KEY_SIZE &&
        sodium_hex2bin(key.b, KEY_SIZE, hex.data(), hex.size(), nullptr, nullptr, nullptr) == 0 &&
        !key_is_zero(&key);
}

static bool read_inbox_limit(std::string_view name, std::string_view value, FSInboxLimits& limits) {
    uint64_t* limit;
    if (name == "inbox_contact_bytes") {
        limit = &limits.contact_bytes;
    } else if (name == "inbox_account_bytes") {
        limit = &limits.account_bytes;
    } else if (name == "inbox_total_bytes") {
        limit = &limits.total_bytes;
    } else if (name == "inbox_contact_messages") {
        limit = &limits.contact_messages;
    } else {
        return false;
    }

    uint64_t parsed;
    if (*limit || !read_number(value, parsed) || !parsed) {
        return false;
    }
    *limit = parsed;
    return true;
}

static bool read_peer_address(std::string_view value, PeerAddress& peer) {
    std::istringstream fields{std::string(value)};
    std::string key, ip, port, extra;
    if (!(fields >> key) || !read_key(key, peer.key)) {
        return false;
    }
    if (!(fields >> ip)) {
        return true;
    }
    in_addr address;
    if (!(fields >> port) || (fields >> extra) || inet_pton(AF_INET, ip.c_str(), &address) != 1 ||
        !read_number(port, peer.port) || !peer.port) {
        return false;
    }
    memcpy(peer.ip, ip.c_str(), ip.size() + 1);
    return true;
}

bool load_node_config(const char* path, NodeConfig& config) {
    std::ifstream file(path);
    if (!file) {
        std::fprintf(stderr, "Could not open node config %s\n", path);
        return false;
    }

    bool has_http_port = false;
    bool has_peer_port = false;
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
            if (key == "http_port" && !has_http_port && read_number(value, config.http_port)) {
                has_http_port = true;
                continue;
            } else if (key == "http_bind" && config.http_bind.empty() && !value.empty()) {
                config.http_bind = value;
                continue;
            } else if (key == "http_max_connections" && !config.http_max_connections &&
                       read_number(value, config.http_max_connections) && config.http_max_connections) {
                continue;
            } else if (key == "http_static_dir" && config.http_static_dir.empty() && !value.empty()) {
                config.http_static_dir = value;
                continue;
            } else if (key == "http_tls_cert" && config.http_tls_cert.empty() && !value.empty()) {
                config.http_tls_cert = value;
                continue;
            } else if (key == "http_tls_key" && config.http_tls_key.empty() && !value.empty()) {
                config.http_tls_key = value;
                continue;
            } else if (key == "peer_port" && !has_peer_port && read_number(value, config.peer_port)) {
                has_peer_port = true;
                continue;
            } else if (key == "peer_bind" && config.peer_bind.empty() && !value.empty()) {
                std::string ip(value);
                in_addr address;
                if (inet_pton(AF_INET, ip.c_str(), &address) == 1) {
                    config.peer_bind = std::move(ip);
                    continue;
                }
            } else if (key == "peer") {
                PeerAddress peer{};
                if (read_peer_address(value, peer)) {
                    config.peers.push_back(peer);
                    continue;
                }
            } else if (key == "account_peer") {
                std::istringstream fields{std::string(value)};
                std::string account, peer, extra;
                PeerAccountRoute route;
                if ((fields >> account >> peer) && !(fields >> extra) &&
                    read_key(account, route.account) && read_key(peer, route.peer)) {
                    config.account_routes.push_back(route);
                    continue;
                }
            } else if (key == "data_dir" && config.data_dir.empty() && !value.empty()) {
                config.data_dir = value;
                continue;
            } else if (key == "disk_quota_bytes" && !disk_quota && read_number(value, disk_quota) && disk_quota) {
                continue;
            } else if (key == "max_put_bytes" && !max_put_bytes && read_number(value, max_put_bytes) && max_put_bytes) {
                continue;
            } else if (key.starts_with("inbox_") && read_inbox_limit(key, value, config.fs.inbox_limits)) {
                continue;
            } else if (key == "offers_per_turn" && !config.offers_per_turn &&
                       read_number(value, config.offers_per_turn) && config.offers_per_turn) {
                continue;
            } else if (key == "redemptions_per_batch" && !config.redemptions_per_batch &&
                       read_number(value, config.redemptions_per_batch) &&
                       config.redemptions_per_batch && config.redemptions_per_batch <= FS_REDEMPTION_PAGE_CAP) {
                continue;
            }
        }

        std::fprintf(stderr, "%s:%zu: invalid or duplicate config entry\n", path, line_number);
        return false;
    }
    if (file.bad() || config.data_dir.empty()) {
        std::fprintf(stderr, "%s: expected data_dir\n", path);
        return false;
    }
    if (config.http_tls_cert.empty() != config.http_tls_key.empty() ||
        (!has_http_port && (!config.http_bind.empty() || config.http_max_connections ||
         !config.http_static_dir.empty() || !config.http_tls_cert.empty()))) {
        std::fprintf(stderr, "%s: HTTP settings require http_port and TLS requires both PEM paths\n", path);
        return false;
    }

#ifndef SZ_NODE_HTTP
    if (has_http_port) {
        std::fprintf(stderr, "Build socialz with -DHTTP=ON to use http_port\n");
        return false;
    }
#endif
    config.http_enabled = has_http_port;
    config.fs.data_dir = config.data_dir.c_str();
    config.fs.max_put_bytes = max_put_bytes;
    if (disk_quota) {
        config.fs.allotted_space = disk_quota;
    }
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
