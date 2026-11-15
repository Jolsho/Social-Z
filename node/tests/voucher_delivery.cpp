/*
 * Copyright (c) 2026 Jolsho
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "manager.h"
#include "sz_common/crypto.h"
#include "sz_common/requests/requests.h"
#include "sz_node/fs.h"
#include "sz_node/sz.h"
#include <cassert>
#include <filesystem>
#include <netinet/in.h>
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
    HashT hash = hash_voucher(&voucher);
    assert(sign_hash(&sender.priv, &voucher.signature, &hash) == 0);
    return offer;
}

static void register_permissions(Actor* rpc, const KeyPair& owner, HashT (&hashes)[2]) {
    Request request{};
    request.kind = REQUEST_NEW_PERMISSIONS;
    request.data.hash_batch = {.owner = owner.pub, .hashes = hashes, .count = 2};
    assert(sign_hash_batch_request(&request, &owner.priv) == 0);
    Vec* body = new_vec(HASH_BATCH_REQUEST_BASE_SIZE + 2 * HASH_SIZE);
    assert(body);
    vec_grow_by(body, marshal_hash_batch_request(body->b, &request));

    EventBuffer* events = new_event_buffer(2);
    MsgBuffer* incoming = new_msg_buffer(4);
    MsgBuffer* outgoing = new_msg_buffer(4);
    assert(events && incoming && outgoing);
    poll_actor(rpc, events, incoming, outgoing, 0);
    *consume_msg(outgoing) = Msg{
        .too = ACTOR_FS, .from = ACTOR_RPC, .reliable = true,
        .id = 1, .code = FS_PERMISSION_BATCH, .priority = PRIORITY_WORK, .data = body,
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
                HashBatchStatus status;
                assert(msg->code == FS_BLOB_REPLY && parse_hash_batch_response(
                    &status, request.kind, msg->data->b, msg->data->len
                ) == 0 && status == HASH_BATCH_APPLIED);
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

int main() {
    assert(sodium_init() >= 0);
    char dir[] = "/tmp/sz-voucher-delivery-XXXXXX";
    assert(mkdtemp(dir));
    KeyPair sender, recipient, client_key, server_key;
    for (KeyPair* keys : {&sender, &recipient, &client_key, &server_key}) {
        assert(new_keypair(keys) == 0);
    }
    assert(fs_enroll_account(dir, "bob", &recipient.pub) == FS_ACCOUNT_ENROLLED);
    SZT* client_node = new_sz();
    SZT* server_node = new_sz();
    assert(client_node && server_node);
    ActorConfig config = default_actor_config(ACTOR_P2P, 8);
    Actor* client_actor = new_actor(client_node, &config);
    Actor* server_actor = new_actor(server_node, &config);
    config.id = ACTOR_RPC;
    Actor* rpc = new_actor(server_node, &config);
    config.id = ACTOR_FS;
    Actor* fs = new_actor(server_node, &config);
    assert(client_actor && server_actor && rpc && fs);

    FSConfig storage{.concurrent_sessions = 4, .data_dir = dir};
    ActorThread* worker = start_fs(fs, &storage);
    assert(worker);
    std::thread router([&] { assert(run(server_node) == 0); });

    HashT hashes[2];
    VoucherSubmission offer = prepare_offer(sender, recipient, hashes);
    register_permissions(rpc, recipient, hashes);
    {
        P2PConfig client_config{.ip = "127.0.0.1", .identity = &client_key};
        P2PConfig server_config{.ip = "127.0.0.1", .identity = &server_key};
        P2P client(client_actor, &client_config), server(server_actor, &server_config);
        assert(client.start_server() == 0 && server.start_server() == 0);
        sockaddr_in address{};
        socklen_t size = sizeof(address);
        assert(getsockname(server.listen_fd_, reinterpret_cast<sockaddr*>(&address), &size) == 0);
        Citizen destination{};
        memcpy(destination.ip_v4, "127.0.0.1", sizeof("127.0.0.1"));
        destination.port_ = ntohs(address.sin_port);
        client.citizens_.map_.emplace(server_key.pub, destination);
        server.citizens_.map_.emplace(client_key.pub, Citizen{});

        ConnID id;
        assert(!client.connect(server_key.pub, &id) && id);
        Connection& conn = client.connections_[id];
        for (VoucherOfferStatus expected : {VOUCHER_OFFER_RETRY, VOUCHER_OFFER_DENIED,
                                            VOUCHER_OFFER_SAVED}) {
            if (expected != VOUCHER_OFFER_RETRY) {
                const Key& forwarder = expected == VOUCHER_OFFER_SAVED ? client_key.pub : server_key.pub;
                server.voucher_forwarders_.insert_or_assign(sender.pub, forwarder);
            }
            Vec* wire = grab_buff(client.buffers_, VOUCHER_SUBMISSION_SIZE);
            assert(wire);
            vec_grow_by(wire, marshal_voucher_submission(wire->b, &offer));
            assert(client.queue_voucher_offer(id, wire) && !wire);

            for (int pass = 0; pass < 100 && !conn.outgoing_offer_->reply; ++pass) {
                assert(client.poll_once(5) && server.poll_once(5));
                assert(conn.outgoing_offer_);
            }
            assert(conn.outgoing_offer_->reply == expected);
            conn.outgoing_offer_.reset();
        }
    }

    stop(server_node);
    router.join();
    wait_on_actor_thread(worker);
    delete worker;
    delete_sz(client_node);
    delete_sz(server_node);
    std::filesystem::remove_all(dir);
}
