/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#pragma once
#include "sz_node/fs.h"
#include <string>

struct NodeConfig {
    bool http_enabled = false;
    uint16_t http_port = 0;
    uint16_t offers_per_turn = 0;
    FSConfig fs{};
    std::string data_dir;
};

bool load_node_config(const char* path, NodeConfig& config);
int enroll_configured_account(const char* path, const char* username, const char* public_key);
