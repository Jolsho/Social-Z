/*
 * Copyright (c) 2026 Jolsho
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "networker.h"
#include "sz_common/crypto.h"
#include "sz_common/requests/requests.h"
#include "sz_node/fs.h"
#include "sz_node/sz.h"
#include <cassert>
#include <filesystem>
#include <sys/socket.h>
#include <thread>

static void register_permissions(Actor& rpc, const KeyPair& owner, HashT (&hashes)[2]) {
    Request request{};
    request.kind = REQUEST_NEW_PERMISSIONS;
    request.data.hash_batch = {.owner = owner.pub, .hashes = hashes, .count = 2};
    assert(sign_hash_batch_request(&request, &owner.priv) == 0);
    Vec* body = new_vec(HASH_BATCH_REQUEST_BASE_SIZE + 2 * HASH_SIZE);
    assert(body);
    vec_grow_by(body, marshal_hash_batch_request(body->b, &request));

    EventBuffer* events = new_event_buffer(4);
    MsgBuffer* incoming = new_msg_buffer(4);
    MsgBuffer* outgoing = new_msg_buffer(4);
    assert(events && incoming && outgoing);
    poll_actor(&rpc, events, incoming, outgoing, 0);
    *consume_msg(outgoing) = Msg{
        .too = ACTOR_FS, .from = ACTOR_RPC, .reliable = true,
        .id = 1, .code = FS_PERMISSION_BATCH, .priority = PRIORITY_WORK, .data = body,
    };
    update_actor(&rpc, &incoming->cursor_, &outgoing->cursor_);

    bool applied = false;
    bool returned = false;
    for (int pass = 0; pass < 20 && (!applied || !returned); ++pass) {
        poll_actor(&rpc, events, incoming, outgoing, 50);
        while (Msg* msg = consume_msg(incoming)) {
            if (msg->is_wiped) {
                assert(msg->data == body);
                returned = true;
            } else {
                HashBatchStatus status;
                assert(msg->code == FS_BLOB_REPLY && parse_hash_batch_response(
                    &status, request.kind, msg->data->b, msg->data->len
                ) == 0 && status == HASH_BATCH_APPLIED);
                applied = true;
            }
            msg_discard(msg);
        }
        update_actor(&rpc, &incoming->cursor_, &outgoing->cursor_);
    }
    assert(applied && returned);
    delete_event_buffer(events);
    delete_msg_buffer(incoming);
    delete_msg_buffer(outgoing);
}

void test_peer_vouchers() {
    char dir[] = "/tmp/sz-peer-vouchers-XXXXXX";
    assert(mkdtemp(dir));
    KeyPair alice_key, bob_key, sender, recipient;
    for (KeyPair* key : {&alice_key, &bob_key, &sender, &recipient}) {
        assert(new_keypair(key) == 0);
    }
    assert(fs_enroll_account(dir, "bob", &recipient.pub) == FS_ACCOUNT_ENROLLED);

    SZT* node = new_sz();
    assert(node);
    ActorConfig config = default_actor_config(ACTOR_P2P, 16);
    Actor* alice_actor = create_actor(&config);
    Actor* bob_actor = new_actor(node, &config);
    config.id = ACTOR_FS;
    Actor* fs = new_actor(node, &config);
    config.id = ACTOR_RPC;
    Actor* rpc = new_actor(node, &config);
    assert(alice_actor && bob_actor && fs && rpc);

    FSConfig storage{.concurrent_sessions = 4, .data_dir = dir};
    ActorThread* worker = start_fs(fs, &storage);
    assert(worker);
    std::thread router([&] { assert(run(node) == 0); });

    VoucherSubmission offer{};
    offer.contact.kind = PERMISSION_CONTACT;
    offer.feed.kind = PERMISSION_FEED;
    offer.contact.giver = offer.feed.giver = recipient.pub;
    offer.contact.recipient = offer.feed.recipient = sender.pub;
    offer.feed.contact_hash = hash_perm(&offer.contact);
    HashT hashes[] = {offer.feed.contact_hash, hash_perm(&offer.feed)};
    assert(sign_hash(&recipient.priv, &offer.contact.signature, &hashes[0]) == 0);
    assert(sign_hash(&recipient.priv, &offer.feed.signature, &hashes[1]) == 0);
    register_permissions(*rpc, recipient, hashes);

    offer.voucher.sender = sender.pub;
    offer.voucher.recipient = recipient.pub;
    offer.voucher.source_peer_key = alice_key.pub;
    offer.voucher.package_size = 1024;
    offer.voucher.expires_at = time(nullptr) + 60;
    offer.voucher.permission_hash = hashes[1];
    HashT signature_hash = hash_voucher(&offer.voucher);
    assert(sign_hash(&sender.priv, &offer.voucher.signature, &signature_hash) == 0);

    {
        peer::VoucherOffer missing_route, wrong_peer, saved, denied;
        peer::Ping ping{13};
        peer::Networker alice(*alice_actor, alice_key), bob(*bob_actor, bob_key);
        int sockets[2];
        assert(socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sockets) == 0);
        ConnID a = alice.attach(sockets[0], bob_key.pub, true);
        ConnID b = bob.attach(sockets[1], alice_key.pub, false);
        assert(a && b);

        auto pump_until = [&](auto done) {
            for (int pass = 0; pass < 100 && !done(); ++pass) {
                assert(alice.poll_once(5) && bob.poll_once(5));
            }
            assert(done());
        };
        using peer::RequestResult;
        pump_until([&] { return alice.ready(a) && bob.ready(b); });
        const auto deadline = peer::Clock::now() + std::chrono::seconds(3);
        assert(alice.offer_voucher(a, offer, missing_route, deadline));
        pump_until([&] { return missing_route.result == RequestResult::Complete; });
        assert(missing_route.status == VOUCHER_OFFER_RETRY);

        bob.bind_account(sender.pub, bob_key.pub);
        assert(alice.offer_voucher(a, offer, wrong_peer, deadline));
        pump_until([&] { return wrong_peer.result == RequestResult::Complete; });
        assert(wrong_peer.status == VOUCHER_OFFER_DENIED);

        bob.bind_account(sender.pub, alice_key.pub);
        VoucherSubmission invalid = offer;
        invalid.voucher.signature.b[0] ^= 1;
        auto saved_id = alice.offer_voucher(a, offer, saved, deadline);
        auto denied_id = alice.offer_voucher(a, invalid, denied, deadline);
        assert(saved_id && denied_id && saved_id != denied_id);
        assert(bob.ping(b, ping, deadline));
        pump_until([&] {
            return saved.result == RequestResult::Complete &&
                   denied.result == RequestResult::Complete && ping.result == RequestResult::Complete;
        });
        assert(saved.status == VOUCHER_OFFER_SAVED && denied.status == VOUCHER_OFFER_DENIED);
    }
    stop(node);
    router.join();
    wait_on_actor_thread(worker);
    delete worker;
    delete_actor(alice_actor);
    delete_sz(node);
    std::filesystem::remove_all(dir);
}
