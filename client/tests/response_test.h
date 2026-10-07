/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#pragma once
#include "networking/networker.h"
#include <assert.h>

static inline int test_parse_response(
    struct Client* cli, ContextID id, uint8_t* bytes, uint64_t size
) {
    uint64_t consumed = 0;
    int result = client_parse_response(cli, id, bytes, size, &consumed);
    if (result == CLIENT_OK || result == CLIENT_PARSE_DONE) {
        assert(consumed == size);
    }
    return result;
}

static inline int test_networker_parse_response(
    Networker* net, ContextID id, uint8_t* bytes, uint64_t size
) {
    uint64_t consumed = 0;
    int result = networker_parse_response(net, id, bytes, size, &consumed);
    if (result == CLIENT_OK || result == CLIENT_PARSE_DONE) {
        assert(consumed == size);
    }
    return result;
}
