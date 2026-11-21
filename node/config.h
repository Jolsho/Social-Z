/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#pragma once
#include "sz_node/fs.h"
#include "sz_node/peer.h"
#include <string>
#include <vector>

struct NodeConfig {
    bool http_enabled = false;
    uint16_t http_port = 0;
    uint16_t http_max_connections = 0;
    std::string http_bind;
    std::string http_static_dir;
    std::string http_tls_cert;
    std::string http_tls_key;
    uint16_t peer_port = 0;
    std::string peer_bind;
    uint16_t offers_per_turn = 0;
    uint16_t redemptions_per_batch = 0;
    std::vector<PeerAddress> peers;
    std::vector<PeerAccountRoute> account_routes;
    FSConfig fs{.msgs_cap = 64, .map_size = 128 * 1024 * 1024,
                .concurrent_sessions = 16, .allotted_space = 512 * 1024 * 1024};
    std::string data_dir;
};

bool load_node_config(const char* path, NodeConfig& config);
int enroll_configured_account(const char* path, const char* username, const char* public_key);
