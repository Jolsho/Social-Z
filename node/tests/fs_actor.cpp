/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "sz_node/fs.h"
#include "sz_node/sz.h"
#include "sz_node/utils/error.h"
#include <cassert>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <poll.h>
#include <thread>

static Vec* send_invalid(MsgBuffer* incoming, ConnID id, Priority priority,
                         bool reliable = false) {
    Vec* data = new_vec(2);
    const uint8_t invalid_path[] = {0xff, 0};
    assert(data && vec_write(data, invalid_path, sizeof(invalid_path)));
    Msg* msg = consume_msg(incoming);
    assert(msg);
    *msg = Msg{
        .too = ACTOR_FS, .from = ACTOR_RPC, .reliable = reliable,
        .id = id, .priority = priority, .data = data,
    };
    return data;
}

static void round_trip(Actor* actor, MsgBuffer* incoming, MsgBuffer* outgoing, ConnID id) {
    poll_actor_main_loop(actor, incoming, outgoing);
    assert(outgoing->size_ == 0);
    Vec* work = send_invalid(incoming, id, PRIORITY_WORK);
    send_invalid(incoming, id + 1, PRIORITY_WORK); // The work queue has room for one.
    Vec* critical = send_invalid(incoming, id + 2, PRIORITY_CRIT);
    update_actor_main_loop(actor, &incoming->cursor_, &outgoing->cursor_);

    bool work_reply = false, critical_reply = false;
    bool work_returned = false, critical_returned = false;
    for (int i = 0; i < 4; i++) {
        while (!poll_actor_main_loop(actor, incoming, outgoing)) {
            pollfd event{.fd = actor->out_event_fd_, .events = POLLIN};
            assert(poll(&event, 1, 2000) == 1);
        }
        Msg* reply = consume_msg(outgoing);
        assert(reply && reply->too == ACTOR_RPC && reply->data);
        if (reply->is_wiped) {
            assert(reply->from == ACTOR_RPC && reply->data->len == 0);
            assert(reply->data->c == reply->data->b);
            if (reply->data == work) {
                assert(!work_returned);
                work_returned = true;
            } else {
                assert(reply->data == critical && !critical_returned);
                critical_returned = true;
            }
        } else {
            assert(reply->from == ACTOR_FS && reply->code == E_MALFORMED);
            if (reply->id == id) {
                assert(!work_reply);
                work_reply = true;
            } else {
                assert(reply->id == id + 2 && !critical_reply);
                critical_reply = true;
            }
            const char* expected = "FS_internal_local() :: invalid path";
            Error error{.msg = expected};
            assert(reply->data->len == error_size(&error));
            assert(memcmp(reply->data->b + KEY_SIZE + sizeof(int) + sizeof(size_t),
                          expected, strlen(expected)) == 0);
        }
        free_vec(reply->data);
        reply->data = nullptr;
        update_actor_main_loop(actor, &incoming->cursor_, &outgoing->cursor_);
    }
    assert(work_reply && critical_reply && work_returned && critical_returned);
}

static void routed_round_trip(SZT* node) {
    ActorConfig config = default_actor_config(ACTOR_RPC, 8);
    config.out_q_sizes.work = 2;
    Actor* rpc = new_actor(node, &config);
    assert(rpc);
    std::thread router([node] { assert(run(node) == 0); });

    EventBuffer* events = new_event_buffer(2);
    MsgBuffer* incoming = new_msg_buffer(2);
    MsgBuffer* outgoing = new_msg_buffer(3);
    assert(events && incoming && outgoing);
    poll_actor(rpc, events, incoming, outgoing, 0);
    assert(msg_has_room(outgoing, PRIORITY_WORK));
    Vec* inputs[] = {
        send_invalid(outgoing, 77, PRIORITY_WORK, true),
        send_invalid(outgoing, 78, PRIORITY_WORK, true),
    };
    // Message slots remain free even though the priority queue is full.
    assert(outgoing->cursor_ < outgoing->size_ && !msg_has_room(outgoing, PRIORITY_WORK));
    update_actor(rpc, &incoming->cursor_, &outgoing->cursor_);

    size_t received = 0, returned = 0;
    for (int i = 0; i < 8 && (received < 2 || returned < 2); i++) {
        poll_actor(rpc, events, incoming, outgoing, 1000);
        assert(events->size >= 0);
        while (Msg* msg = consume_msg(incoming)) {
            assert(msg->too == ACTOR_RPC && msg->data);
            if (msg->is_wiped) {
                assert(returned < 2 && msg->from == ACTOR_RPC && msg->data == inputs[returned]);
                returned++;
            } else {
                assert(received < 2 && msg->from == ACTOR_FS && msg->id == 77 + received);
                assert(msg->code == E_MALFORMED);
                received++;
            }
            free_vec(msg->data);
            msg->data = nullptr;
        }
        update_actor(rpc, &incoming->cursor_, &outgoing->cursor_);
    }
    assert(received == 2 && returned == 2);

    stop(node);
    router.join();
    delete_event_buffer(events);
    delete_msg_buffer(incoming);
    delete_msg_buffer(outgoing);
}

int main() {
    char data_dir[] = "/tmp/sz-fs-actor-XXXXXX";
    assert(mkdtemp(data_dir));
    std::filesystem::path root(data_dir);
    std::filesystem::create_directories(root / "fs/f_tree/tmp");
    auto existing_file = root / "fs/f_tree/tmp/existing";
    std::ofstream(existing_file) << "preserve";

    ActorConfig config = default_actor_config(ACTOR_FS, 8);
    config.in_q_sizes.work = 1;
    SZT* node = new_sz();
    assert(node);
    Actor* actor = new_actor(node, &config);
    assert(actor && !new_actor(node, &config));
    FSConfig invalid{.data_dir = existing_file.c_str()};
    assert(!start_fs(actor, &invalid));

    FSConfig fs{.msgs_cap = 2, .map_size = 4 * 1024 * 1024, .data_dir = data_dir};
    ActorThread* thread = start_fs(actor, &fs);
    assert(thread);
    // An idle poll must be safe before any actor messages have arrived.
    pollfd idle{.fd = actor->out_event_fd_, .events = POLLIN};
    assert(poll(&idle, 1, 2000) == 1);
    MsgBuffer* incoming = new_msg_buffer(3);
    MsgBuffer* outgoing = new_msg_buffer(1);
    assert(incoming && outgoing);

    // Reuse the slots enough times to exercise wraparound on both actor channels.
    for (ConnID id = 1; id < 40; id += 3) {
        round_trip(actor, incoming, outgoing, id);
    }

    delete_msg_buffer(incoming);
    delete_msg_buffer(outgoing);
    routed_round_trip(node);
    wait_on_actor_thread(thread);
    delete thread;
    delete_sz(node);
    assert(std::filesystem::file_size(existing_file) == 8);
    std::filesystem::remove_all(root);
}
