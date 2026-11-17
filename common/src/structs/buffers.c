/*
 * Copyright (c) 2026 Jolsho
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "sz_common/buffers.h"
#include <stdlib.h>
#include <string.h>

BufferCaps* default_caps() {
    BufferCaps* caps = malloc(sizeof(BufferCaps));
    if (!caps) {
        return NULL;
    }

    *caps = (BufferCaps){.small = 16, .message = 16, .page = 16, .frame = 16, .file = 2};

    return caps;
}


BufferStore* new_buffer_store(BufferCaps* caps) {
    BufferStore* bs = calloc(1, sizeof(BufferStore));

    if (!caps) {
        caps = default_caps();
    }
    if (!bs || !caps) {
        free(bs);
        free(caps);
        return NULL;
    }

    const BufferSize sizes[] = {BUFF_512, BUFF_1K, BUFF_8K, BUFF_SU, BUFF_1M};
    const size_t capacities[] = {
        caps->small, caps->message, caps->page, caps->frame, caps->file,
    };
    free(caps);
    bs->buffers_ = calloc(BUFFER_SIZE_CNT, sizeof(*bs->buffers_));
    if (!bs->buffers_) {
        free(bs);
        return NULL;
    }
    for (size_t i = 0; i < BUFFER_SIZE_CNT; i++) {
        bs->sizes_[i] = sizes[i];
        bs->capacities[i] = capacities[i];
        if (capacities[i]) {
            bs->buffers_[i] = calloc(capacities[i], sizeof(Vec*));
            if (!bs->buffers_[i]) {
                delete_buffer_store(bs);
                return NULL;
            }
        }
    }
    return bs;
}


Vec* grab_buff(BufferStore* bs, size_t size) {
    if (!size || size > BUFF_1M) {
        return NULL;
    }

    for (size_t i = 0; i < BUFFER_SIZE_CNT; i++) {
        if (size > bs->sizes_[i]) {
            continue;
        }

        // File readers request the full MiB explicitly. Intermediate sizes stay exact.
        if (bs->sizes_[i] == BUFF_1M && size != BUFF_1M) {
            break;
        }
        if (bs->sizes[i]) {
            return bs->buffers_[i][--bs->sizes[i]];
        }
        size = bs->sizes_[i];
        break;
    }

    Vec* v = malloc(sizeof(*v));
    if (!v) {
        return NULL;
    }
    uint8_t* bytes = malloc(size);
    if (!bytes) {
        free(v);
        return NULL;
    }
    *v = (Vec){.b = bytes, .c = bytes, .cap = size};
    return v;
}

void delete_buffer_store(BufferStore* bs) {
    if (!bs) {
        return;
    }
    for (size_t i = 0; i < BUFFER_SIZE_CNT; i++) {
        for (size_t j = 0; j < bs->sizes[i]; j++) {
            free_vec(bs->buffers_[i][j]);
        }
        free(bs->buffers_[i]);
    }
    free(bs->buffers_);
    free(bs);
}


void put_buff(BufferStore* bs, Vec* v) {
    if (!v) {
        return;
    }

    for (size_t i = 0; i < BUFFER_SIZE_CNT; i++) {
        if (v->cap != bs->sizes_[i] || bs->sizes[i] == bs->capacities[i]) {
            continue;
        }

        v->len = 0;
        v->c = v->b;
        memset(v->b, 0, v->cap);
        bs->buffers_[i][bs->sizes[i]++] = v;
        return;
    }

    free_vec(v);
}
