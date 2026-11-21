/*
 * Copyright (c) 2026 Jolsho
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "networker.h"
#include "sockets.h"
#include "sz_common/crypto.h"
#include "sz_common/paths.h"
#include <cassert>
#include <memory>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>
#include <vector>

#ifdef SZ_PEER_TEST_FS
void test_peer_vouchers();
#endif

int main() {
    KeyPair alice_key, bob_key;
    assert(new_keypair(&alice_key) == 0 && new_keypair(&bob_key) == 0);
    int sockets[2];
    assert(socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sockets) == 0);

    using peer::Clock;
    using peer::RequestResult;
    peer::Ping outgoing{3}, incoming{5}, expired{8}, retry{8}, disconnected{13};
    ActorConfig config = default_actor_config(ACTOR_P2P, 8);
    std::unique_ptr<Actor, decltype(&delete_actor)> alice_actor(create_actor(&config), delete_actor);
    std::unique_ptr<Actor, decltype(&delete_actor)> bob_actor(create_actor(&config), delete_actor);
    assert(alice_actor && bob_actor);
    peer::Networker alice(*alice_actor, alice_key), bob(*bob_actor, bob_key);
    ConnID alice_id = peer::attach(alice, sockets[0], bob_key.pub, true);
    ConnID bob_id = peer::attach(bob, sockets[1], alice_key.pub, false);
    assert(alice_id && bob_id);

    auto pump_until = [&](auto done) {
        for (int pass = 0; pass < 100 && !done(); ++pass) {
            assert(peer::poll_once(alice, 5) && peer::poll_once(bob, 5));
        }
        assert(done());
    };
    pump_until([&] { return peer::ready(alice, alice_id) && peer::ready(bob, bob_id); });

    // Both requests are pending before either side reads.
    const auto deadline = Clock::now() + std::chrono::seconds(2);
    PeerRequestID a = peer::ping(alice, alice_id, outgoing, deadline);
    PeerRequestID b = peer::ping(bob, bob_id, incoming, deadline);
    assert(a && b && (a & 1u) && !(b & 1u));
    pump_until([&] {
        return outgoing.result == RequestResult::Complete &&
               incoming.result == RequestResult::Complete;
    });

    // Force a partial write of a maximum-size frame on the live connection.
    int send_buffer = 16384;
    assert(setsockopt(sockets[0], SOL_SOCKET, SO_SNDBUF, &send_buffer, sizeof(send_buffer)) == 0);
    std::vector<uint8_t> frame(BUFF_1M + 1, 0x5a);
    auto& sender = alice.connections_[alice_id];
    auto& receiver = bob.connections_[bob_id];
    assert(!peer::queue_frame(alice, sender, P2P_PONG, b, frame.data(), frame.size()));
    assert(peer::queue_frame(alice, sender, P2P_PONG, b, frame.data(), BUFF_1M));

    Packet& packet = sender.writes.front().packet;
    assert(write(sockets[0], packet.get_prefix_cursor(), 5) == 5);
    packet.prefix_cursor_ = 5;
    assert(peer::read_frame(bob, receiver));
    assert(receiver.reader.prefix_cursor_ == 5 && !receiver.reader.buff_);

    assert(peer::write_frame(alice, sender) && !sender.writes.empty());
    assert(packet.prefix_cursor_ == Packet::PREFIX_LEN);
    uint64_t partial = packet.body_cursor_;
    assert(partial > 0 && partial < BUFF_1M);
    assert(peer::write_frame(alice, sender) && packet.body_cursor_ == partial);
    assert(peer::read_frame(bob, receiver) && receiver.reader.body_cursor_ == partial);
    assert(peer::read_frame(bob, receiver) && receiver.reader.body_cursor_ == partial);

    // The completed request ignores its reply after the full frame authenticates.
    pump_until([&] { return sender.writes.empty() && !receiver.reader.prefix_cursor_; });
    assert(peer::ready(alice, alice_id) && peer::ready(bob, bob_id));

    PeerRequestID old = peer::ping(alice, alice_id, expired, Clock::now());
    assert(old && peer::poll_once(alice, 10) && expired.result == RequestResult::TimedOut);
    assert(peer::poll_once(bob, 10) && peer::poll_once(bob, 10));
    pollfd queued_reply{.fd = sockets[0], .events = POLLIN};
    assert(poll(&queued_reply, 1, 1000) == 1 && (queued_reply.revents & POLLIN));

    // The old reply carries the same payload and slot index as the replacement.
    PeerRequestID next = peer::ping(alice, alice_id, retry, Clock::now() + std::chrono::seconds(2));
    assert(next && old != next && old % peer::REQUEST_SLOTS == next % peer::REQUEST_SLOTS);
    assert(peer::poll_once(alice, 10) && retry.result == RequestResult::Pending);
    pump_until([&] { return retry.result == RequestResult::Complete; });

    assert(peer::ping(alice, alice_id, disconnected, Clock::now() + std::chrono::seconds(2)));
    assert(shutdown(sockets[1], SHUT_RDWR) == 0);
    pump_until([&] { return disconnected.result == RequestResult::Disconnected; });
    assert(!peer::ready(alice, alice_id));
    pump_until([&] { return !peer::ready(bob, bob_id); });

    uint16_t port = 0;
    assert(peer::listen_peer(bob, nullptr, port));
    assert(peer::set_peer_address(alice, bob_key.pub, "127.0.0.1", port));
    peer::trust_peer(alice, bob_key.pub);

    // An address lets Alice dial Bob. Bob still needs Alice's trusted key to accept her.
    alice_id = peer::connect_peer(alice, bob_key.pub);
    assert(alice_id);
    pump_until([&] { return alice.connections_[alice_id].fd < 0; });
    assert(!peer::ready(bob, bob_id));

    peer::trust_peer(bob, alice_key.pub);
    alice_id = peer::connect_peer(alice, bob_key.pub);
    assert(alice_id && peer::connect_peer(alice, bob_key.pub) == alice_id);
    pump_until([&] { return peer::ready(alice, alice_id); });
    assert(peer::ready(bob, bob_id));

#ifdef SZ_PEER_TEST_FS
    test_peer_vouchers();
#endif
}
