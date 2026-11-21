/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#pragma once
#include <string_view>

struct HttpConnection;

void serve_static_file(HttpConnection& connection, std::string_view target, bool head);
bool read_static_chunk(HttpConnection& connection);
