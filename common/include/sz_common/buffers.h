/*
 * Copyright (c) 2026 Jolsho
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#pragma once 
#include "sz_common/vec.h"
#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef uint64_t BufferSize;
#define BUFF_512    ((BufferSize)512)
#define BUFF_1K     ((BufferSize)1024)
#define BUFF_8K     ((BufferSize)8192)
#define BUFF_SU     ((BufferSize)65386)
#define BUFF_1M     ((BufferSize)1048576)

#define BUFFER_SIZE_CNT 5

typedef struct BufferCaps {
    size_t small;
    size_t message;
    size_t page;
    size_t frame;
    size_t file;
} BufferCaps;

typedef struct {
    BufferSize sizes_[BUFFER_SIZE_CNT];

    Vec*** buffers_;
    size_t sizes[BUFFER_SIZE_CNT];
    size_t capacities[BUFFER_SIZE_CNT];

} BufferStore;
BufferCaps* default_caps();
BufferStore* new_buffer_store(BufferCaps*);
void delete_buffer_store(BufferStore* bs);
// Requests through BUFF_SU use the smallest fitting bucket. Larger sizes stay exact.
Vec* grab_buff(BufferStore* bs, size_t size);
void put_buff(BufferStore* bs, Vec* v);

#ifdef __cplusplus
}
#endif
