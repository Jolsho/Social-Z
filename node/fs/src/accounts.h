/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#pragma once
#include "sz_node/fs.h"
#include "sz_node/utils/key.hpp"
#include <filesystem>
#include <map>
#include <string>

struct LocalAccounts {
    std::map<std::string, Key, std::less<>> by_username;
    std::map<Key, std::string, KeyCompare> by_key;
};

bool load_accounts(LocalAccounts& locals, const std::filesystem::path& data_dir);
