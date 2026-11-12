/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "sz_node/sz.h"
#include "sz_node/utils/shutdown.h"
#include <errno.h>
#include <signal.h>
#include <stdlib.h>
#include <sys/epoll.h>
#include <sys/signalfd.h>
#include <unistd.h>

typedef struct ActorMainView {
    Actor* actor;
    MsgBuffer* out;
    MsgBuffer* free_in;
} ActorMainView;

struct SZT {
    int epoll_fd_;
    int signal_fd_;
    sigset_t previous_mask_;
    ActorMainView actors_[ACTOR_COUNT];
};

SZT* new_sz(void) {
    SZT* sz = calloc(1, sizeof(*sz));
    if (!sz) {
        return NULL;
    }
    sz->epoll_fd_ = epoll_create1(EPOLL_CLOEXEC);
    if (sz->epoll_fd_ < 0) {
        free(sz);
        return NULL;
    }
    sz->signal_fd_ = -1;
    return sz;
}

void delete_sz(SZT* sz) {
    if (!sz) {
        return;
    }
    for (size_t i = 0; i < ACTOR_COUNT; i++) {
        ActorMainView* view = &sz->actors_[i];
        delete_msg_buffer(view->out);
        delete_msg_buffer(view->free_in);
        delete_actor(view->actor);
    }
    if (sz->signal_fd_ >= 0) {
        close(sz->signal_fd_);
        pthread_sigmask(SIG_SETMASK, &sz->previous_mask_, NULL);
    }
    close(sz->epoll_fd_);
    free(sz);
}

int stop_on_signal(SZT* sz) {
    if (!sz || sz->signal_fd_ >= 0) {
        return -1;
    }
    sigset_t signals;
    sigemptyset(&signals);
    sigaddset(&signals, SIGINT);
    sigaddset(&signals, SIGTERM);
    if (pthread_sigmask(SIG_BLOCK, &signals, &sz->previous_mask_) != 0) {
        return -1;
    }

    int fd = signalfd(-1, &signals, SFD_NONBLOCK | SFD_CLOEXEC);
    struct epoll_event event = {.events = EPOLLIN, .data.fd = fd};
    if (fd >= 0 && epoll_ctl(sz->epoll_fd_, EPOLL_CTL_ADD, fd, &event) == 0) {
        sz->signal_fd_ = fd;
        return 0;
    }
    if (fd >= 0) {
        close(fd);
    }
    pthread_sigmask(SIG_SETMASK, &sz->previous_mask_, NULL);
    return -1;
}

void stop(SZT* sz) {
    sz_shutdown();
    if (!sz) {
        return;
    }
    for (size_t i = 0; i < ACTOR_COUNT; i++) {
        Actor* actor = sz->actors_[i].actor;
        if (actor) {
            const uint64_t wake = 1;
            write(actor->out_event_fd_, &wake, sizeof(wake));
            break;
        }
    }
}

Actor* new_actor(SZT* sz, ActorConfig* conf) {
    if (!sz || !conf || conf->id >= ACTOR_COUNT || sz->actors_[conf->id].actor) {
        return NULL;
    }
    Actor* actor = create_actor(conf);
    if (!actor) {
        return NULL;
    }
    MsgBuffer* out = new_msg_buffer(conf->event_cap);
    MsgBuffer* free_in = new_msg_buffer(conf->event_cap);
    struct epoll_event event = {.events = EPOLLIN, .data.fd = actor->out_event_fd_};
    if (!out || !free_in ||
        epoll_ctl(sz->epoll_fd_, EPOLL_CTL_ADD, actor->out_event_fd_, &event) != 0) {
        delete_msg_buffer(out);
        delete_msg_buffer(free_in);
        delete_actor(actor);
        return NULL;
    }
    sz->actors_[conf->id] = (ActorMainView){.actor = actor, .out = out, .free_in = free_in};
    return actor;
}

int run(SZT* sz) {
    if (!sz) {
        return -1;
    }
    struct epoll_event events[ACTOR_COUNT + 1];
    while (!should_shutdown()) {
        int count = epoll_wait(sz->epoll_fd_, events, ACTOR_COUNT + 1, 3000);
        if (count < 0 && errno != EINTR) {
            return -1;
        }
        for (int i = 0; i < count && sz->signal_fd_ >= 0; i++) {
            if (events[i].data.fd == sz->signal_fd_) {
                struct signalfd_siginfo signal;
                if (read(sz->signal_fd_, &signal, sizeof(signal)) == sizeof(signal)) {
                    sz_shutdown();
                    break;
                }
            }
        }
        if (should_shutdown()) {
            break;
        }

        // Refresh destination capacity before moving any messages.
        for (size_t i = 0; i < ACTOR_COUNT; i++) {
            ActorMainView* view = &sz->actors_[i];
            if (view->actor) {
                poll_actor_main_loop(view->actor, view->free_in, view->out);
            }
        }
        for (size_t i = 0; i < ACTOR_COUNT; i++) {
            ActorMainView* from = &sz->actors_[i];
            if (!from->actor) {
                continue;
            }
            Msg* msg;
            while ((msg = consume_msg(from->out))) {
                if (msg->too >= ACTOR_COUNT || !sz->actors_[msg->too].actor) {
                    free_vec(msg->data);
                    msg->data = NULL;
                    continue;
                }
                MsgBuffer* inbox = sz->actors_[msg->too].free_in;
                if (msg->reliable &&
                    (msg->priority >= PRIORITY_COUNT || !msg_has_room(inbox, msg->priority))) {
                    unconsume_msg(from->out);
                    break;
                }
                Msg* destination = consume_msg(inbox);
                if (!destination) {
                    // Leave the payload owned by the sender until a destination slot opens.
                    unconsume_msg(from->out);
                    break;
                }
                *destination = *msg;
                msg->data = NULL;
            }
        }
        for (size_t i = 0; i < ACTOR_COUNT; i++) {
            ActorMainView* view = &sz->actors_[i];
            if (view->actor && (view->free_in->cursor_ || view->out->cursor_)) {
                update_actor_main_loop(view->actor, &view->free_in->cursor_, &view->out->cursor_);
            }
        }
    }
    return 0;
}
