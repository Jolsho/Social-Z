/*
 * Copyright (c) 2026 Jolsho
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "manager.h"
#include "sz_common/crypto.h"
#include "sz_common/hash.h"
#include "sz_common/requests/requests.h"
#include "sz_node/fs.h"
#include "sz_node/sz.h"
#include "sz_node/utils/db.h"
#include <cassert>
#include <endian.h>
#include <filesystem>
#include <netinet/in.h>
#include <poll.h>
#include <sodium.h>
#include <thread>

static VoucherSubmission prepare_offer(
    const KeyPair& sender, const KeyPair& recipient, HashT (&permissions)[2]
) {
    VoucherSubmission offer{};
    offer.contact.kind = PERMISSION_CONTACT;
    offer.feed.kind = PERMISSION_FEED;
    offer.contact.giver = offer.feed.giver = recipient.pub;
    offer.contact.recipient = offer.feed.recipient = sender.pub;
    permissions[0] = offer.feed.contact_hash = hash_perm(&offer.contact);
    permissions[1] = hash_perm(&offer.feed);
    assert(sign_hash(&recipient.priv, &offer.contact.signature, &permissions[0]) == 0);
    assert(sign_hash(&recipient.priv, &offer.feed.signature, &permissions[1]) == 0);

    Voucher& voucher = offer.voucher;
    voucher.sender = sender.pub;
    voucher.recipient = recipient.pub;
    voucher.source_peer_key = {{4}};
    voucher.package_size = 1024;
    voucher.expires_at = time(nullptr) + 60;
    voucher.permission_hash = permissions[1];
    return offer;
}

static void submit_to_storage(Actor* rpc, FSBlobMessage code, Vec* body) {
    EventBuffer* events = new_event_buffer(2);
    MsgBuffer* incoming = new_msg_buffer(4);
    MsgBuffer* outgoing = new_msg_buffer(4);
    assert(events && incoming && outgoing);
    poll_actor(rpc, events, incoming, outgoing, 0);
    *consume_msg(outgoing) = Msg{
        .too = ACTOR_FS, .from = ACTOR_RPC, .reliable = true,
        .id = 1, .code = code, .priority = PRIORITY_WORK, .data = body,
    };
    update_actor(rpc, &incoming->cursor_, &outgoing->cursor_);

    bool acknowledged = false, returned = false;
    for (int pass = 0; pass < 20 && (!acknowledged || !returned); ++pass) {
        poll_actor(rpc, events, incoming, outgoing, 50);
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
                    assert(parse_voucher_batch_response(&status, msg->data->b, msg->data->len)
                        == 0 && status == VOUCHER_BATCH_QUEUED);
                }
                acknowledged = true;
            }
            free_vec(msg->data);
            msg->data = nullptr;
        }
        update_actor(rpc, &incoming->cursor_, &outgoing->cursor_);
    }
    assert(acknowledged && returned);
    delete_event_buffer(events);
    delete_msg_buffer(incoming);
    delete_msg_buffer(outgoing);
}

static void register_permissions(Actor* rpc, const KeyPair& owner, HashT (&hashes)[2]) {
    Request request{};
    request.kind = REQUEST_NEW_PERMISSIONS;
    request.data.hash_batch = {.owner = owner.pub, .hashes = hashes, .count = 2};
    assert(sign_hash_batch_request(&request, &owner.priv) == 0);
    Vec* body = new_vec(HASH_BATCH_REQUEST_BASE_SIZE + 2 * HASH_SIZE);
    assert(body);
    vec_grow_by(body, marshal_hash_batch_request(body->b, &request));
    submit_to_storage(rpc, FS_PERMISSION_BATCH, body);
}

static HashT queue_offer(Actor* rpc, const KeyPair& owner, VoucherSubmission& offer) {
    HashT hash = hash_voucher(&offer.voucher);
    assert(sign_hash(&owner.priv, &offer.voucher.signature, &hash) == 0);

    constexpr size_t size = VOUCHER_BATCH_HEADER_SIZE + VOUCHER_SUBMISSION_SIZE + SIGNATURE_SIZE;
    Vec* body = new_vec(size);
    assert(body);
    Request request{};
    request.kind = REQUEST_QUEUE_VOUCHERS;
    request.data.voucher_batch = {.owner = owner.pub, .count = 1};
    vec_grow_by(body, marshal_voucher_batch_request(body->b, &request));
    vec_grow_by(body, marshal_voucher_submission(body->c, &offer));
    Hasher hasher = new_hasher();
    hash_update(&hasher, body->b + VOUCHER_BATCH_HEADER_SIZE, VOUCHER_SUBMISSION_SIZE);
    vec_grow_by(body, SIGNATURE_SIZE);
    assert(body->len == size && sign_voucher_batch_request(body->b, size, &owner.priv) == 0);
    submit_to_storage(rpc, FS_VOUCHER_BATCH, body);
    return hash_finalize(&hasher);
}

static OutboxOffer make_outbox_offer(
    VoucherSubmission& voucher, const KeyPair& owner, const Key& peer
) {
    HashT signed_hash = hash_voucher(&voucher.voucher);
    assert(sign_hash(&owner.priv, &voucher.voucher.signature, &signed_hash) == 0);
    OutboxOffer offer{.peer = peer, .phase = OutboxPhase::AwaitingReply};
    auto& packet = offer.entry.packet;
    assert(marshal_voucher_submission(packet, &voucher) == sizeof(packet));
    Hasher hasher = new_hasher();
    hash_update(&hasher, packet, sizeof(packet));
    offer.entry.id = {.owner = owner.pub, .packet_hash = hash_finalize(&hasher)};
    return offer;
}

static void check_outbox(const std::string& dir, const Key& owner,
                         const std::array<HashT, 5>& hashes, uint64_t started) {
    LMDB* db = new_lmdb((dir + "/fs/lmdb").c_str(), 0);
    assert(db);
    MDB_txn* txn = start_rd_txn(db);
    uint8_t key[1 + KEY_SIZE + HASH_SIZE] = {'O'};
    memcpy(key + 1, owner.b, KEY_SIZE);
    for (size_t i = 0; i < hashes.size(); ++i) {
        memcpy(key + 1 + KEY_SIZE, hashes[i].b, HASH_SIZE);
        MDB_val id{sizeof(key), key}, stored;
        int result = mdb_get(txn, db->dbi_, &id, &stored);
        if (i == 1 || i == 2) { // DENIED and SAVED.
            assert(result == MDB_NOTFOUND);
        } else { // Missing route, timeout, and disconnect keep the offer queued.
            uint64_t retry_at;
            assert(result == 0 && stored.mv_size == VOUCHER_SUBMISSION_SIZE + sizeof(retry_at));
            const auto* value = static_cast<const uint8_t*>(stored.mv_data);
            memcpy(&retry_at, value + VOUCHER_SUBMISSION_SIZE, sizeof(retry_at));
            assert(be64toh(retry_at) > started);
            Hasher hasher = new_hasher();
            hash_update(&hasher, value, VOUCHER_SUBMISSION_SIZE);
            HashT hash = hash_finalize(&hasher);
            assert(hash_is_equal(&hash, &hashes[i]));
        }
    }
    mdb_txn_abort(txn);
    close_lmdb(db);
}

static void check_saved_offer(const std::string& dir, const Key& recipient, const HashT& hash) {
    LMDB* db = new_lmdb((dir + "/fs/lmdb").c_str(), 0);
    assert(db);
    uint8_t key[1 + KEY_SIZE + HASH_SIZE] = {'I'};
    memcpy(key + 1, recipient.b, KEY_SIZE);
    memcpy(key + 1 + KEY_SIZE, hash.b, HASH_SIZE);
    MDB_txn* txn = start_rd_txn(db);
    assert(exists(db, key, sizeof(key), txn) == 0);
    mdb_txn_abort(txn);
    close_lmdb(db);
}

static void add_route(P2P& sender, P2P& peer, const Key& recipient) {
    sockaddr_in address{};
    socklen_t size = sizeof(address);
    assert(getsockname(peer.listen_fd_, reinterpret_cast<sockaddr*>(&address), &size) == 0);
    Citizen destination{};
    memcpy(destination.ip_v4, "127.0.0.1", sizeof("127.0.0.1"));
    destination.port_ = ntohs(address.sin_port);
    sender.citizens_.map_.emplace(peer.keys_.pub, destination);
    peer.citizens_.map_.emplace(sender.keys_.pub, Citizen{});
    sender.account_peers_.emplace(recipient, peer.keys_.pub);
}

int main() {
    assert(sodium_init() >= 0);
    char dir[] = "/tmp/sz-voucher-delivery-XXXXXX";
    assert(mkdtemp(dir));
    KeyPair sender, sister, recipient, other_recipient, client_key, server_key, other_peer;
    for (auto* keys : {&sender, &sister, &recipient, &other_recipient,
                      &client_key, &server_key, &other_peer}) {
        assert(new_keypair(keys) == 0);
    }
    // Alice sorts first in the durable outbox.
    if (memcmp(sender.pub.b, sister.pub.b, KEY_SIZE) > 0) {
        std::swap(sender, sister);
    }
    std::string client_dir = std::string(dir) + "/alice";
    std::string server_dir = std::string(dir) + "/bob";
    std::string other_dir = std::string(dir) + "/other";
    assert(fs_enroll_account(client_dir.c_str(), "alice", &sender.pub) == FS_ACCOUNT_ENROLLED);
    assert(fs_enroll_account(client_dir.c_str(), "sister", &sister.pub) == FS_ACCOUNT_ENROLLED);
    assert(fs_enroll_account(server_dir.c_str(), "bob", &recipient.pub) == FS_ACCOUNT_ENROLLED);
    SZT* client_node = new_sz();
    SZT* server_node = new_sz();
    SZT* other_node = new_sz();
    assert(client_node && server_node && other_node);
    ActorConfig config = default_actor_config(ACTOR_P2P, 8);
    Actor* client_actor = new_actor(client_node, &config);
    Actor* server_actor = new_actor(server_node, &config);
    Actor* other_actor = new_actor(other_node, &config);
    config.id = ACTOR_RPC;
    Actor* client_rpc = new_actor(client_node, &config);
    Actor* server_rpc = new_actor(server_node, &config);
    config.id = ACTOR_FS;
    Actor* client_fs = new_actor(client_node, &config);
    Actor* server_fs = new_actor(server_node, &config);
    Actor* other_fs = new_actor(other_node, &config);
    assert(client_actor && server_actor && other_actor && client_rpc && server_rpc &&
           client_fs && server_fs && other_fs);

    FSConfig client_storage{.concurrent_sessions = 4, .data_dir = client_dir.c_str()};
    FSConfig server_storage{.concurrent_sessions = 4, .data_dir = server_dir.c_str()};
    FSConfig other_storage{.concurrent_sessions = 4, .data_dir = other_dir.c_str()};
    ActorThread* client_worker = start_fs(client_fs, &client_storage);
    ActorThread* server_worker = start_fs(server_fs, &server_storage);
    ActorThread* other_worker = start_fs(other_fs, &other_storage);
    assert(client_worker && server_worker && other_worker);
    std::thread client_router([&] { assert(run(client_node) == 0); });
    std::thread server_router([&] { assert(run(server_node) == 0); });
    std::thread other_router([&] { assert(run(other_node) == 0); });

    HashT hashes[2];
    VoucherSubmission offer = prepare_offer(sender, recipient, hashes);
    register_permissions(server_rpc, recipient, hashes);
    std::array<HashT, 5> queued;
    uint64_t started = time(nullptr);
    {
        P2PConfig client_config{
            .ip = "127.0.0.1", .identity = &client_key, .deliver_vouchers = true,
            .offers_per_turn = 3,
        };
        P2PConfig server_config{.ip = "127.0.0.1", .identity = &server_key};
        P2PConfig other_config{.ip = "127.0.0.1", .identity = &other_peer};
        P2P client(client_actor, &client_config), server(server_actor, &server_config);
        P2P other(other_actor, &other_config);
        assert(client.start_server() == 0 && server.start_server() == 0 && other.start_server() == 0);
        add_route(client, server, recipient.pub);
        add_route(client, other, other_recipient.pub);
        auto wait_until = [&](auto condition) {
            for (int pass = 0; pass < 500 && !condition(); ++pass) {
                assert(client.poll_once(3) && server.poll_once(3) && other.poll_once(3));
            }
            assert(condition());
        };

        for (size_t i = 0; i < queued.size(); ++i) {
            VoucherSubmission candidate = offer;
            candidate.voucher.package_hash.b[0] = static_cast<uint8_t>(i);
            if (i == 1) {
                candidate.voucher.permission_hash.b[0] ^= 1; // FS denies this binding.
            }

            auto& current = client.outbox_.offers[0];
            if (i == 0) {
                client.account_peers_.erase(recipient.pub);
                queued[i] = queue_offer(client_rpc, sender, candidate);
                wait_until([&] {
                    return current.phase == OutboxPhase::Done &&
                        hash_is_equal(&current.entry.id.packet_hash, &queued[i]);
                });
                client.account_peers_.emplace(recipient.pub, server_key.pub);
                continue;
            }

            queued[i] = queue_offer(client_rpc, sender, candidate);
            wait_until([&] {
                return client.outbox_.count == 1 && current.phase == OutboxPhase::AwaitingReply;
            });
            if (i == 3) {
                ConnID id = current.conn;
                auto& packets = client.connections_[id].direct_packets_;
                // Drain Alice's socket writes while Bob's P2P actor is idle.
                for (int pass = 0; pass < 100 && !packets.empty(); ++pass) {
                    assert(client.poll_once(5));
                }
                assert(packets.empty() && current.phase == OutboxPhase::AwaitingReply);
                client.remove_socket(id);
            } else if (i == 4) {
                Connection& connection = client.connections_[current.conn];
                int fd = connection.fd_;
                current.deadline = {};
                assert(client.poll_once(5));
                assert(current.phase != OutboxPhase::AwaitingReply && connection.fd_ == fd);
            }
            wait_until([&] { return current.phase == OutboxPhase::Done; });
        }

        wait_until([&] { return key_is_zero(&client.outbox_.cursor.owner); });
        VoucherSubmission to_other = prepare_offer(sender, other_recipient, hashes);
        for (uint8_t n = 10; n < 12; ++n) {
            offer.voucher.package_hash.b[0] = to_other.voucher.package_hash.b[0] = n;
            queue_offer(client_rpc, sender, offer);
            queue_offer(client_rpc, sender, to_other);
        }
        VoucherSubmission from_sister = prepare_offer(sister, recipient, hashes);
        queue_offer(client_rpc, sister, from_sister);

        // Three offers fit in Alice's turn. Two peers should be active at once.
        wait_until([&] {
            return client.outbox_.count == 3 && client.outbox_.cursor.owner == sender.pub;
        });
        ConnID first = 0;
        size_t sending = 0;
        for (size_t i = 0; i < 3; ++i) {
            const auto& current = client.outbox_.offers[i];
            if (current.phase == OutboxPhase::AwaitingReply) {
                assert(current.conn != first);
                first = current.conn;
                ++sending;
            }
        }
        assert(sending == 2);

        // Her sister gets a turn before Alice's fourth offer.
        wait_until([&] { return client.outbox_.cursor.owner == sister.pub; });
        assert(client.outbox_.count == 1);
        wait_until([&] {
            return client.outbox_.count == 1 && client.outbox_.cursor.owner == sender.pub;
        });
        wait_until([&] { return client.outbox_.offers[0].phase == OutboxPhase::Done; });

        // Both peers queue an offer before either side sends, on the same TCP connection.
        VoucherSubmission reverse = prepare_offer(recipient, sender, hashes);
        register_permissions(client_rpc, sender, hashes);
        offer.voucher.package_hash.b[0] = 21;
        auto forward = make_outbox_offer(offer, sender, server_key.pub);
        auto backward = make_outbox_offer(reverse, recipient, client_key.pub);
        ConnID client_id = client.key_to_conn_.at(server_key.pub);
        ConnID server_id = server.key_to_conn_.at(client_key.pub);
        assert(client.send_outbox_offer(forward) == client_id);
        assert(server.send_outbox_offer(backward) == server_id);
        assert(client.connections_[client_id].outbound_ && !server.connections_[server_id].outbound_);
        assert((forward.request_id & 1u) == 1 && (backward.request_id & 1u) == 0);
        wait_until([&] {
            return forward.phase == OutboxPhase::Remove && backward.phase == OutboxPhase::Remove;
        });

        // Retry the exact same offer. The old reply has the right hash and slot, but the wrong ID.
        PeerRequestID old_id = forward.request_id;
        Vec* body = grab_buff(server.buffers_, VOUCHER_OFFER_REPLY_SIZE);
        assert(body);
        vec_grow_by(body, marshal_voucher_offer_reply(
            body->b, VOUCHER_OFFER_DENIED, &forward.entry.id.packet_hash
        ));
        Msg late{.too = ACTOR_P2P, .from = ACTOR_P2P, .code = PEER_VOUCHER_OFFER_REPLY, .data = body};
        assert(server.queue_peer_packet(server_id, late, old_id));
        for (int pass = 0; pass < 100 && !server.connections_[server_id].direct_packets_.empty();
             ++pass) {
            assert(server.poll_once(5));
        }
        assert(server.connections_[server_id].direct_packets_.empty());

        forward.phase = OutboxPhase::AwaitingReply;
        assert(client.send_outbox_offer(forward) == client_id);
        assert(forward.request_id != old_id);
        assert(peer_request_index(forward.request_id) == peer_request_index(old_id));
        pollfd readable{.fd = client.connections_[client_id].fd_, .events = POLLIN};
        assert(poll(&readable, 1, 1000) == 1 && (readable.revents & POLLIN));
        assert(client.poll_once(100));
        assert(forward.phase == OutboxPhase::AwaitingReply);
        wait_until([&] { return forward.phase == OutboxPhase::Remove; });
    }

    stop(client_node);
    stop(server_node);
    stop(other_node);
    client_router.join();
    server_router.join();
    other_router.join();
    for (ActorThread* worker : {client_worker, server_worker, other_worker}) {
        wait_on_actor_thread(worker);
        delete worker;
    }
    check_outbox(client_dir, sender.pub, queued, started);
    check_saved_offer(server_dir, recipient.pub, queued[2]);
    delete_sz(client_node);
    delete_sz(server_node);
    delete_sz(other_node);
    std::filesystem::remove_all(dir);
}
