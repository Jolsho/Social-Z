/*
 * Copyright (c) 2026 Jolsho
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "networker.h"
#include "sockets.h"
#include "sz_common/crypto.h"
#include "sz_common/hash.h"
#include "sz_common/requests/requests.h"
#include "sz_node/fs.h"
#include "sz_node/sz.h"
#include "sz_node/utils/db.h"
#include <cassert>
#include <endian.h>
#include <filesystem>
#include <sys/socket.h>
#include <thread>

static void submit_rpc(Actor& rpc, FSBlobMessage code, Vec* body) {
    EventBuffer* events = new_event_buffer(4);
    MsgBuffer* incoming = new_msg_buffer(4);
    MsgBuffer* outgoing = new_msg_buffer(4);
    assert(events && incoming && outgoing);
    poll_actor(&rpc, events, incoming, outgoing, 0);
    *consume_msg(outgoing) = Msg{
        .too = ACTOR_FS, .from = ACTOR_RPC, .reliable = true,
        .id = 1, .code = code, .priority = PRIORITY_WORK, .data = body,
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
                assert(msg->code == FS_BLOB_REPLY && msg->data);
                if (code == FS_PERMISSION_BATCH) {
                    HashBatchStatus status;
                    assert(parse_hash_batch_response(
                        &status, REQUEST_NEW_PERMISSIONS, msg->data->b, msg->data->len
                    ) == 0 && status == HASH_BATCH_APPLIED);
                } else {
                    VoucherBatchStatus status;
                    assert(parse_voucher_batch_response(&status, msg->data->b, msg->data->len) == 0);
                    assert(status == VOUCHER_BATCH_QUEUED);
                }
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

static void register_permissions(Actor& rpc, const KeyPair& owner, HashT (&hashes)[2]) {
    Request request{};
    request.kind = REQUEST_NEW_PERMISSIONS;
    request.data.hash_batch = {.owner = owner.pub, .hashes = hashes, .count = 2};
    assert(sign_hash_batch_request(&request, &owner.priv) == 0);
    Vec* body = new_vec(HASH_BATCH_REQUEST_BASE_SIZE + 2 * HASH_SIZE);
    assert(body);
    vec_grow_by(body, marshal_hash_batch_request(body->b, &request));
    submit_rpc(rpc, FS_PERMISSION_BATCH, body);
}

static std::array<HashT, 3> queue_offers(Actor& rpc, const KeyPair& sender,
                                        const std::array<VoucherSubmission, 3>& offers) {
    size_t size = VOUCHER_BATCH_HEADER_SIZE + offers.size() * VOUCHER_SUBMISSION_SIZE + SIGNATURE_SIZE;
    Vec* body = new_vec(size);
    assert(body);
    Request request{};
    request.kind = REQUEST_QUEUE_VOUCHERS;
    request.data.voucher_batch = {
        .owner = sender.pub, .count = static_cast<uint32_t>(offers.size()),
    };
    vec_grow_by(body, marshal_voucher_batch_request(body->b, &request));
    std::array<HashT, 3> hashes;
    for (size_t i = 0; i < offers.size(); ++i) {
        uint8_t* packet = body->c;
        assert(marshal_voucher_submission(packet, &offers[i]) == VOUCHER_SUBMISSION_SIZE);
        Hasher hasher = new_hasher();
        hash_update(&hasher, packet, VOUCHER_SUBMISSION_SIZE);
        hashes[i] = hash_finalize(&hasher);
        vec_grow_by(body, VOUCHER_SUBMISSION_SIZE);
    }
    vec_grow_by(body, SIGNATURE_SIZE);
    assert(sign_voucher_batch_request(body->b, body->len, &sender.priv) == 0);
    submit_rpc(rpc, FS_VOUCHER_BATCH, body);
    return hashes;
}

static void check_outbox(const std::string& dir, const Key& owner,
                         const std::array<HashT, 3>& offers, time_t started) {
    LMDB* db = new_lmdb((dir + "/fs/lmdb").c_str(), 0);
    assert(db);
    MDB_txn* txn = start_rd_txn(db);
    for (size_t i = 0; i < offers.size(); ++i) {
        uint8_t key[1 + KEY_SIZE + HASH_SIZE] = {'O'};
        memcpy(key + 1, owner.b, KEY_SIZE);
        memcpy(key + 1 + KEY_SIZE, offers[i].b, HASH_SIZE);
        MDB_val id{sizeof(key), key}, stored;
        int result = mdb_get(txn, db->dbi_, &id, &stored);
        if (i < 2) {
            assert(result == MDB_NOTFOUND); // SAVED and DENIED remove the offer.
        } else {
            uint64_t retry_at;
            assert(result == 0 && stored.mv_size == VOUCHER_SUBMISSION_SIZE + sizeof(retry_at));
            const auto* record = static_cast<const uint8_t*>(stored.mv_data);
            memcpy(&retry_at, record + VOUCHER_SUBMISSION_SIZE, sizeof(retry_at));
            assert(be64toh(retry_at) > static_cast<uint64_t>(started));
        }
    }
    mdb_txn_abort(txn);
    close_lmdb(db);
}

static void check_incoming_offer(const char* dir, const Key& recipient, const HashT& hash,
                                 const Key& forwarder, const Key& source) {
    LMDB* db = new_lmdb((std::string(dir) + "/fs/lmdb").c_str(), 0);
    assert(db);
    MDB_txn* txn = start_rd_txn(db);
    uint8_t key[1 + KEY_SIZE + HASH_SIZE] = {'I'};
    memcpy(key + 1, recipient.b, KEY_SIZE);
    memcpy(key + 1 + KEY_SIZE, hash.b, HASH_SIZE);
    MDB_val id{sizeof(key), key}, stored;
    assert(mdb_get(txn, db->dbi_, &id, &stored) == 0 && stored.mv_size == FS_VOUCHER_OFFER_SIZE);
    const auto* packet = static_cast<const uint8_t*>(stored.mv_data);
    assert(memcmp(packet, forwarder.b, KEY_SIZE) == 0);
    VoucherSubmission saved;
    assert(parse_voucher_submission(&saved, packet + KEY_SIZE, VOUCHER_SUBMISSION_SIZE) > 0);
    assert(memcmp(saved.voucher.source_peer_key.b, source.b, KEY_SIZE) == 0);
    mdb_txn_abort(txn);
    close_lmdb(db);
}

void test_peer_vouchers() {
    char dir[] = "/tmp/sz-peer-vouchers-XXXXXX";
    assert(mkdtemp(dir));
    KeyPair alice_key, bob_key, source_peer, sender, recipient;
    for (KeyPair* key : {&alice_key, &bob_key, &source_peer, &sender, &recipient}) {
        assert(new_keypair(key) == 0);
    }
    assert(fs_enroll_account(dir, "bob", &recipient.pub) == FS_ACCOUNT_ENROLLED);
    std::string alice_dir = std::string(dir) + "/alice";
    assert(fs_enroll_account(alice_dir.c_str(), "alice", &sender.pub) == FS_ACCOUNT_ENROLLED);

    SZT* node = new_sz();
    SZT* alice_node = new_sz();
    assert(node && alice_node);
    ActorConfig config = default_actor_config(ACTOR_P2P, 16);
    Actor* alice_actor = new_actor(alice_node, &config);
    Actor* bob_actor = new_actor(node, &config);
    config.id = ACTOR_FS;
    Actor* fs = new_actor(node, &config);
    Actor* alice_fs = new_actor(alice_node, &config);
    config.id = ACTOR_RPC;
    Actor* rpc = new_actor(node, &config);
    Actor* alice_rpc = new_actor(alice_node, &config);
    assert(alice_actor && bob_actor && fs && rpc && alice_fs && alice_rpc);

    FSConfig storage{.concurrent_sessions = 4, .data_dir = dir};
    ActorThread* worker = start_fs(fs, &storage);
    FSConfig alice_storage{.concurrent_sessions = 4, .data_dir = alice_dir.c_str()};
    ActorThread* alice_worker = start_fs(alice_fs, &alice_storage);
    assert(worker && alice_worker);
    std::thread router([&] { assert(run(node) == 0); });
    std::thread alice_router([&] { assert(run(alice_node) == 0); });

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
    offer.voucher.source_peer_key = source_peer.pub;
    offer.voucher.package_size = 1024;
    offer.voucher.expires_at = time(nullptr) + 60;
    offer.voucher.permission_hash = hashes[1];
    HashT signature_hash = hash_voucher(&offer.voucher);
    assert(sign_hash(&sender.priv, &offer.voucher.signature, &signature_hash) == 0);

    std::array<HashT, 3> queued;
    time_t started = time(nullptr);
    {
        peer::VoucherOffer without_home_binding, saved, denied;
        peer::Ping ping{13};
        peer::Networker alice(*alice_actor, alice_key), bob(*bob_actor, bob_key);
        int sockets[2];
        assert(socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sockets) == 0);
        ConnID a = peer::attach(alice, sockets[0], bob_key.pub, true);
        ConnID b = peer::attach(bob, sockets[1], alice_key.pub, false);
        assert(a && b);

        auto pump_until = [&](auto done) {
            for (int pass = 0; pass < 100 && !done(); ++pass) {
                assert(peer::poll_once(alice, 5) && peer::poll_once(bob, 5));
            }
            assert(done());
        };
        using peer::RequestResult;
        pump_until([&] { return peer::ready(alice, a) && peer::ready(bob, b); });
        const auto deadline = peer::Clock::now() + std::chrono::seconds(3);
        assert(peer::offer_voucher(alice, a, offer, without_home_binding, deadline));
        pump_until([&] { return without_home_binding.result == RequestResult::Complete; });
        assert(without_home_binding.status == VOUCHER_OFFER_SAVED);

        // Bob knows a different home peer for Alice. Her signed offer still arrives here.
        peer::bind_account(bob, sender.pub, source_peer.pub);
        VoucherSubmission invalid = offer;
        invalid.voucher.signature.b[0] ^= 1;
        auto saved_id = peer::offer_voucher(alice, a, offer, saved, deadline);
        auto denied_id = peer::offer_voucher(alice, a, invalid, denied, deadline);
        assert(saved_id && denied_id && saved_id != denied_id);
        assert(peer::ping(bob, b, ping, deadline));
        pump_until([&] {
            return saved.result == RequestResult::Complete &&
                   denied.result == RequestResult::Complete && ping.result == RequestResult::Complete;
        });
        assert(saved.status == VOUCHER_OFFER_SAVED && denied.status == VOUCHER_OFFER_DENIED);

        peer::close_connection(alice, alice.connections_[a]);
        pump_until([&] { return !peer::ready(bob, b); });
        uint16_t port = 0;
        assert(peer::listen_loopback(bob, port));
        peer::trust_peer(bob, alice_key.pub);
        assert(peer::set_peer_address(alice, bob_key.pub, "127.0.0.1", port));

        // Use a fresh package hash so the TCP exchange must save a new record on Bob.
        offer.voucher.package_hash.b[0] = 1;
        HashT hash = hash_voucher(&offer.voucher);
        assert(sign_hash(&sender.priv, &offer.voucher.signature, &hash) == 0);
        VoucherSubmission unrouted = offer;
        unrouted.voucher.recipient = sender.pub;
        queued = queue_offers(*alice_rpc, sender, {offer, invalid, unrouted});
        peer::bind_account(alice, recipient.pub, bob_key.pub);
        peer::enable_outbox(alice);
        pump_until([&] { return alice.outbox_.next_pull > peer::Clock::now(); });
    }
    stop(node);
    stop(alice_node);
    router.join();
    alice_router.join();
    wait_on_actor_thread(worker);
    wait_on_actor_thread(alice_worker);
    delete worker;
    delete alice_worker;
    check_outbox(alice_dir, sender.pub, queued, started);
    check_incoming_offer(dir, recipient.pub, queued[0], alice_key.pub, source_peer.pub);
    delete_sz(alice_node);
    delete_sz(node);
    std::filesystem::remove_all(dir);
}
