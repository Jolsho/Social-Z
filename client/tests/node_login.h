/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#pragma once

#include "sz_common/codec.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef size_t (*TestPostSocial)(
    uint16_t port, const uint8_t* request, size_t size, uint8_t* reply, size_t capacity
);
typedef enum NodeClientTest {
    TEST_NODE_LOGIN,
    TEST_NODE_PACKAGE,
    TEST_NODE_DELETE,
    TEST_NODE_PUBLISH,
} NodeClientTest;

void check_client_node(
    uint16_t port, const KeyPair* owner, TestPostSocial post_social,
    NodeClientTest test, int cache_directory
);

#ifdef __cplusplus
}
#else
struct Client;
void test_storage_use_directory(int directory);
void test_storage_poll(struct Client* cli);
#endif
