/*
 * Copyright (c) 2026 Jolsho
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "networker.h"
#include "sz_common/crypto.h"
#include <cassert>
#include <memory>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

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
    ConnID alice_id = alice.attach(sockets[0], bob_key.pub, true);
    ConnID bob_id = bob.attach(sockets[1], alice_key.pub, false);
    assert(alice_id && bob_id);

    auto pump_until = [&](auto done) {
        for (int pass = 0; pass < 100 && !done(); ++pass) {
            assert(alice.poll_once(5) && bob.poll_once(5));
        }
        assert(done());
    };
    pump_until([&] { return alice.ready(alice_id) && bob.ready(bob_id); });

    // Both requests are pending before either side reads.
    const auto deadline = Clock::now() + std::chrono::seconds(2);
    PeerRequestID a = alice.ping(alice_id, outgoing, deadline);
    PeerRequestID b = bob.ping(bob_id, incoming, deadline);
    assert(a && b && (a & 1u) && !(b & 1u));
    pump_until([&] {
        return outgoing.result == RequestResult::Complete &&
               incoming.result == RequestResult::Complete;
    });

    PeerRequestID old = alice.ping(alice_id, expired, Clock::now());
    assert(old && alice.poll_once(10) && expired.result == RequestResult::TimedOut);
    assert(bob.poll_once(10) && bob.poll_once(10));
    pollfd queued_reply{.fd = sockets[0], .events = POLLIN};
    assert(poll(&queued_reply, 1, 1000) == 1 && (queued_reply.revents & POLLIN));

    // The old reply carries the same payload and slot index as the replacement.
    PeerRequestID next = alice.ping(alice_id, retry, Clock::now() + std::chrono::seconds(2));
    assert(next && old != next && old % peer::REQUEST_SLOTS == next % peer::REQUEST_SLOTS);
    assert(alice.poll_once(10) && retry.result == RequestResult::Pending);
    pump_until([&] { return retry.result == RequestResult::Complete; });

    assert(alice.ping(alice_id, disconnected, Clock::now() + std::chrono::seconds(2)));
    assert(shutdown(sockets[1], SHUT_RDWR) == 0);
    pump_until([&] { return disconnected.result == RequestResult::Disconnected; });
    assert(!alice.ready(alice_id));

#ifdef SZ_PEER_TEST_FS
    test_peer_vouchers();
#endif
}
