/*
 * Copyright (c) 2026 Jolsho
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "sz_common/queue.h"
#include <stdlib.h>
#include <limits.h>
#include <stdint.h>
#include <string.h>

SPSCQueue* new_queue(size_t item_size, size_t capacity, uint8_t parent) {
    (void)parent;
    SPSCQueue* q = malloc(sizeof(*q));
    if (q && !q_init(q, item_size, capacity)) {
        free(q);
        return NULL;
    }
    return q;
}

bool q_init(SPSCQueue* q, size_t item_size, size_t capacity) {
    // Cursors count items. Keep a spare slot to distinguish full from empty.
    if (!item_size || capacity >= INT_MAX || capacity + 1 > SIZE_MAX / item_size) {
        return false;
    }
    q->buffer_ = malloc(item_size * (capacity + 1));
    if (!q->buffer_) {
        return false;
    }
    atomic_init(&q->head_, 0);
    atomic_init(&q->tail_, 0);
    q->item_size_ = item_size;
    q->capacity_ = capacity + 1;
    return true;
}

void q_destroy(SPSCQueue* q) {
    free(q->buffer_);
    q->buffer_ = NULL;
}

bool q_has_space(SPSCQueue* q) {
    size_t head = atomic_load(&q->head_);
    return (head + 1) % q->capacity_ != (size_t)atomic_load(&q->tail_);
}

size_t q_space(const SPSCQueue* q) {
    size_t head = atomic_load(&q->head_);
    size_t tail = atomic_load(&q->tail_);
    return (tail + q->capacity_ - head - 1) % q->capacity_;
}

void* q_reserve(SPSCQueue* q) {
    return q_has_space(q) ? q->buffer_ + atomic_load(&q->head_) * q->item_size_ : NULL;
}

void q_commit(SPSCQueue* q) {
    int head = atomic_load(&q->head_);
    size_t next = (head + 1) % q->capacity_;
    atomic_store(&q->head_, next);
}

void* q_front(SPSCQueue* q) {
    int tail = atomic_load(&q->tail_);
    return tail != atomic_load(&q->head_) ? q->buffer_ + tail * q->item_size_ : NULL;
}

void q_pop_front(SPSCQueue* q) {
    int tail = atomic_load(&q->tail_);
    if (tail != atomic_load(&q->head_)) {
        atomic_store(&q->tail_, (tail + 1) % q->capacity_);
    }
}

void* q_back(SPSCQueue* q) {
    size_t head = atomic_load(&q->head_);
    if (head == (size_t)atomic_load(&q->tail_)) {
        return NULL;
    }
    size_t last = (head + q->capacity_ - 1) % q->capacity_;
    return q->buffer_ + last * q->item_size_;
}

void q_pop_back(SPSCQueue* q) {
    size_t head = atomic_load(&q->head_);
    if (head != (size_t)atomic_load(&q->tail_)) {
        atomic_store(&q->head_, (head + q->capacity_ - 1) % q->capacity_);
    }
}

void* q_step(SPSCQueue* q, void* item, size_t steps) {
    if (!item) {
        return NULL;
    }
    size_t index = ((uint8_t*)item - q->buffer_) / q->item_size_;
    size_t head = atomic_load(&q->head_);
    size_t available = (head + q->capacity_ - index) % q->capacity_;
    return steps < available
        ? q->buffer_ + ((index + steps) % q->capacity_) * q->item_size_
        : NULL;
}

size_t q_take_elements(SPSCQueue* src, SPSCQueue* dst, size_t cap) {
    if (src->item_size_ != dst->item_size_) {
        return 0;
    }
    size_t count = 0;
    while (count < cap) {
        const void* item = q_front(src);
        void* slot = q_reserve(dst);
        if (!item || !slot) {
            break;
        }
        memcpy(slot, item, src->item_size_);
        q_commit(dst);
        q_pop_front(src);
        count++;
    }
    return count;
}
