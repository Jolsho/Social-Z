/*
 * Copyright (c) 2026 Jolsho
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "sz_node/msgT.h"
#include <stdlib.h>
#include <unistd.h>

Msg* msg_new(uint8_t from, size_t cap, uint8_t* bytes) {
    Msg* m = (Msg*)malloc(sizeof(Msg) * cap);
    m->is_wiped = false;
    m->too = 0;
    m->from = from;
    m->reliable = false;

    m->id = 0;
    m->code = 0;
    m->owned_fd = 0;

    if (!bytes) {
        m->data->b = (uint8_t*)malloc(cap);
    } else {
        m->data->b = bytes;
    }
    m->data->len = 0;
    m->data->cap = cap;

    return m;
}

int msg_take_fd(Msg* m) {
    int fd = m->owned_fd;
    m->owned_fd = 0;
    return fd ? fd : -1;
}

void msg_discard(Msg* m) {
    if (m->owned_fd) {
        close(msg_take_fd(m));
    }
    free_vec(m->data);
    m->data = NULL;
}

void msg_wipe(Msg* m) {
    m->is_wiped = true;
    m->too = 0;
    m->id = 0;
    m->code = -1;
    if (m->data) {
        m->data->len = 0;
        m->data->c = m->data->b;
    }
    m->priority = PRIORITY_COUNT;
}

int msg_resize(Msg* m, size_t new_cap) {
    if (!m->data) return -1;

    if (new_cap <= m->data->cap) {
        m->data->len = new_cap;
        return 0;
    }

    uint8_t* next = (uint8_t*)realloc(m->data, new_cap);

    if (!next)
        return -1;

    m->data->b = next;
    m->data->cap = new_cap;

    if (m->data->len > new_cap)
        m->data->len = new_cap;

    return 0;
}


MsgBuffer* new_msg_buffer(size_t cap) {
    if (!cap || cap > SIZE_MAX / sizeof(Msg*)) {
        return NULL;
    }
    MsgBuffer* buff = calloc(1, sizeof(*buff));
    if (!buff) {
        return NULL;
    }
    buff->cap_ = cap;
    buff->msgs_ = malloc(sizeof(*buff->msgs_) * cap);
    if (!buff->msgs_) {
        free(buff);
        return NULL;
    }
    return buff;
}

void delete_msg_buffer(MsgBuffer* buff) {
    if (!buff) {
        return;
    }
    free(buff->msgs_);
    free(buff);
}

Msg* consume_msg(MsgBuffer* buff) {
    if (buff->cursor_ == buff->size_) return NULL;
    Msg* m = *(buff->msgs_ + buff->cursor_); // From back
    buff->cursor_++;
    return m;
}
void unconsume_msg(MsgBuffer* buff) {
    if (buff->cursor_ == 0) return; 
    buff->cursor_--;
}

bool msg_has_room(const MsgBuffer* buff, Priority priority) {
    if (buff->cursor_ == buff->size_ || priority >= PRIORITY_COUNT) {
        return false;
    }

    size_t room = buff->room_[priority];
    for (size_t i = 0; i < buff->cursor_ && room; i++) {
        room -= buff->msgs_[i]->priority == priority;
    }
    return room != 0;
}

size_t remaining_space(MsgBuffer* buff) {
    return buff->cap_ - buff->size_;
}
