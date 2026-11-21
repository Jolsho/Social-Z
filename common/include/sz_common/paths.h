/*
 * Copyright (c) 2026 Jolsho
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#pragma once
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef uint8_t LOG_PATH; 
#define LOG_LOG  ((LOG_PATH)0)

typedef uint8_t P2P_PATH; 
#define P2P_PING        ((P2P_PATH)3)
#define P2P_PONG        ((P2P_PATH)4)

#ifdef __cplusplus
}
#endif
