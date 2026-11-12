/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "sz_node/utils/chans.h"
#include <assert.h>
#include <stdlib.h>
#include <unistd.h>

Channel* new_channel(
    size_t msg_cap, Actors parent,
    const ChannelSizes* sizes, const ChannelSizes* budgets
) {
    Channel* c = calloc(1, sizeof(*c));
    if (!c) {
        return NULL;
    }
    c->msgs_ = calloc(msg_cap, sizeof(*c->msgs_));
    c->msg_cap_ = msg_cap;
    c->parent_ = parent;
    if (!c->msgs_ || !q_init(&c->free_, sizeof(size_t), msg_cap) ||
        !q_init(&c->in_use_, sizeof(size_t), msg_cap)) {
        delete_channel(c);
        return NULL;
    }

    const size_t capacities[] = {sizes->critical, sizes->control, sizes->work, sizes->telemetry};
    const size_t limits[] = {budgets->critical, budgets->control, budgets->work, budgets->telemetry};
    for (size_t i = 0; i < PRIORITY_COUNT; i++) {
        if (!q_init(&c->q_[i], sizeof(size_t), capacities[i])) {
            delete_channel(c);
            return NULL;
        }
        c->budgets_[i] = limits[i];
        atomic_init(&c->accepted_[i], 0);
        atomic_init(&c->dropped_[i], 0);
    }
    for (size_t i = 0; i < msg_cap; i++) {
        c->msgs_[i].from = parent;
        *(size_t*)q_reserve(&c->free_) = i;
        q_commit(&c->free_);
    }
    return c;
}

void delete_channel(Channel* c) {
    if (!c) {
        return;
    }
    for (size_t i = 0; i < PRIORITY_COUNT; i++) {
        q_destroy(&c->q_[i]);
    }
    q_destroy(&c->free_);
    q_destroy(&c->in_use_);
    if (c->msgs_) {
        for (size_t i = 0; i < c->msg_cap_; i++) {
            msg_discard(&c->msgs_[i]);
        }
    }
    free(c->msgs_);
    free(c);
}

bool has_space(Channel* c, Priority p) {
    return q_has_space(&c->q_[p]);
}

void change_budget(Channel* c, size_t idx, size_t bud) {
    c->budgets_[idx] = bud;
}

QueueStats stats(Channel* c, Priority p) {
    QueueStats s = {
        .accepted = atomic_load(&c->accepted_[p]),
        .dropped = atomic_load(&c->dropped_[p]),
    };
    s.delta_accepted = s.accepted - c->accepted_last_log_[p];
    s.delta_dropped = s.dropped - c->dropped_last_log_[p];
    uint64_t total = s.delta_accepted + s.delta_dropped;
    s.drop_rate = total ? (float)s.delta_dropped / total : 0.0f;
    c->accepted_last_log_[p] = s.accepted;
    c->dropped_last_log_[p] = s.dropped;
    return s;
}

ChanSetStats snapshot(Channel* c) {
    return (ChanSetStats){
        .critical = stats(c, PRIORITY_CRIT),
        .control = stats(c, PRIORITY_CONT),
        .work = stats(c, PRIORITY_WORK),
        .telemetry = stats(c, PRIORITY_TELE),
    };
}

void poll_channel(Channel* c, MsgBuffer* msgs) {
    msgs->cursor_ = msgs->size_ = 0;

    // Unconsumed slots stay in the consumer's FIFO and lead the next view.
    for (size_t* slot = q_front(&c->in_use_); slot && msgs->size_ < msgs->cap_;
         slot = q_step(&c->in_use_, slot, 1)) {
        msgs->msgs_[msgs->size_++] = &c->msgs_[*slot];
    }
    for (size_t i = 0; i < PRIORITY_COUNT && msgs->size_ < msgs->cap_; i++) {
        size_t priority = c->current_;
        c->current_ = (priority + 1) % PRIORITY_COUNT;
        SPSCQueue* pending = &c->q_[priority];
        for (size_t n = 0; n < c->budgets_[priority] && msgs->size_ < msgs->cap_; n++) {
            const size_t* slot = q_front(pending);
            if (!slot) {
                break;
            }
            size_t* used = q_reserve(&c->in_use_);
            assert(used);
            *used = *slot;
            msgs->msgs_[msgs->size_++] = &c->msgs_[*slot];
            q_commit(&c->in_use_);
            q_pop_front(pending);
        }
    }
}

void free_msgs(Channel* c, size_t size) {
    for (size_t i = 0; i < size; i++) {
        size_t idx = *(size_t*)q_front(&c->in_use_);
        q_pop_front(&c->in_use_);

        // The consumer owns the payload. Unclaimed descriptors close with their slots.
        Msg* msg = &c->msgs_[idx];
        if (msg->owned_fd) {
            close(msg->owned_fd);
        }
        *msg = (Msg){.from = c->parent_};
        *(size_t*)q_reserve(&c->free_) = idx;
        q_commit(&c->free_);
    }
}

void get_free_msgs(Channel* c, MsgBuffer* msgs) {
    msgs->cursor_ = msgs->size_ = 0;
    for (size_t i = 0; i < PRIORITY_COUNT; i++) {
        msgs->room_[i] = q_space(&c->q_[i]);
    }
    for (size_t* slot = q_front(&c->free_); slot && msgs->size_ < msgs->cap_;
         slot = q_step(&c->free_, slot, 1)) {
        msgs->msgs_[msgs->size_++] = &c->msgs_[*slot];
    }
}

void use_free_msgs(Channel* c, size_t size) {
    size_t* source = q_front(&c->free_);
    for (size_t i = 0; i < size; i++) {
        size_t idx = *source;
        source = q_step(&c->free_, source, 1);
        Msg* msg = &c->msgs_[idx];
        Priority p = msg->priority;
        size_t* queued = p < PRIORITY_COUNT ? q_reserve(&c->q_[p]) : NULL;
        if (!queued) {
            assert(!msg->reliable);
            if (p < PRIORITY_COUNT) {
                atomic_fetch_add(&c->dropped_[p], 1);
            }
            msg_discard(msg);
            *msg = (Msg){.from = c->parent_};
            continue;
        }

        // A dropped message leaves its slot free. Move the next accepted message there.
        size_t target = *(size_t*)q_front(&c->free_);
        if (target != idx) {
            c->msgs_[target] = *msg;
            *msg = (Msg){.from = c->parent_};
        }
        q_pop_front(&c->free_);
        *queued = target;
        q_commit(&c->q_[p]);
        atomic_fetch_add(&c->accepted_[p], 1);
    }
}
