/*
 * Copyright (c) 2026 Jolsho
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "networker.h"
#include "inbox_delivery.h"
#include "redeem_voucher.h"
#include "sockets.h"
#include "fulfill_voucher.h"
#include "sz_common/crypto.h"
#include "sz_common/hash.h"
#include "sz_common/requests/requests.h"
#include "sz_node/fs.h"
#include "sz_node/sz.h"
#include "sz_node/utils/db.h"
#include <algorithm>
#include <cassert>
#include <cerrno>
#include <endian.h>
#include <filesystem>
#include <fstream>
#include <sodium/utils.h>
#include <span>
#include <sys/socket.h>
#include <thread>
#include <vector>

static void submit_rpc(Actor& rpc, FSBlobMessage code, Vec* body,
                       RequestKind kind = REQUEST_NEW_PERMISSIONS) {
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
                assert(msg->code == FS_BLOB_REPLY);
                if (code == FS_BLOB_REQUEST) {
                    assert(kind == REQUEST_BLOB_DELETE && !msg->data);
                } else if (code == FS_PERMISSION_BATCH) {
                    assert(msg->data);
                    HashBatchStatus status;
                    assert(parse_hash_batch_response(
                        &status, kind, msg->data->b, msg->data->len
                    ) == 0 && status == HASH_BATCH_APPLIED);
                } else {
                    assert(msg->data);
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

static void delete_package(Actor& rpc, const KeyPair& owner, const HashT& label) {
    Request request{.kind = REQUEST_BLOB_DELETE, .data = {.blob = {.owner = owner.pub, .label = label}}};
    assert(sign_blob_request(&request, &owner.priv) == 0);
    Vec* body = new_vec(BLOB_DELETE_REQUEST_SIZE);
    assert(body);
    vec_grow_by(body, marshal_blob_request(body->b, &request));
    submit_rpc(rpc, FS_BLOB_REQUEST, body, request.kind);
}

static void update_permissions(Actor& rpc, const KeyPair& owner, std::span<HashT> hashes,
                               RequestKind kind = REQUEST_NEW_PERMISSIONS) {
    Request request{};
    request.kind = kind;
    request.data.hash_batch = {
        .owner = owner.pub, .hashes = hashes.data(), .count = static_cast<uint32_t>(hashes.size()),
    };
    assert(sign_hash_batch_request(&request, &owner.priv) == 0);
    Vec* body = new_vec(HASH_BATCH_REQUEST_BASE_SIZE + hashes.size_bytes());
    assert(body);
    vec_grow_by(body, marshal_hash_batch_request(body->b, &request));
    submit_rpc(rpc, FS_PERMISSION_BATCH, body, kind);
}

static std::array<HashT, 4> queue_offers(Actor& rpc, const KeyPair& sender,
                                       const std::array<VoucherSubmission, 4>& offers) {
    size_t size = VOUCHER_BATCH_HEADER_SIZE + offers.size() * VOUCHER_SUBMISSION_SIZE + SIGNATURE_SIZE;
    Vec* body = new_vec(size);
    assert(body);
    Request request{};
    request.kind = REQUEST_QUEUE_VOUCHERS;
    request.data.voucher_batch = {
        .owner = sender.pub, .count = static_cast<uint32_t>(offers.size()),
    };
    vec_grow_by(body, marshal_voucher_batch_request(body->b, &request));
    std::array<HashT, 4> hashes;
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
                         const std::array<HashT, 4>& offers, uint64_t unrouted_expiry) {
    LMDB* db = new_lmdb((dir + "/fs/lmdb").c_str(), 0);
    assert(db);
    MDB_txn* txn = start_rd_txn(db);
    for (size_t i = 0; i < offers.size(); ++i) {
        uint8_t key[1 + KEY_SIZE + HASH_SIZE] = {'O'};
        memcpy(key + 1, owner.b, KEY_SIZE);
        memcpy(key + 1 + KEY_SIZE, offers[i].b, HASH_SIZE);
        MDB_val id{sizeof(key), key}, stored;
        int result = mdb_get(txn, db->dbi_, &id, &stored);
        if (i != 2) {
            assert(result == MDB_NOTFOUND); // Saved, denied, and expired offers leave the outbox.
        } else {
            uint64_t retry_at;
            assert(result == 0 && stored.mv_size == VOUCHER_SUBMISSION_SIZE + sizeof(retry_at) + 1);
            const auto* record = static_cast<const uint8_t*>(stored.mv_data);
            memcpy(&retry_at, record + VOUCHER_SUBMISSION_SIZE, sizeof(retry_at));
            assert(be64toh(retry_at) == unrouted_expiry);
            assert(record[stored.mv_size - 1] == 1);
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
    assert(mdb_get(txn, db->dbi_, &id, &stored) == 0);
    assert(stored.mv_size == FS_VOUCHER_OFFER_SIZE ||
           stored.mv_size == FS_VOUCHER_OFFER_SIZE + sizeof(uint64_t));
    const auto* packet = static_cast<const uint8_t*>(stored.mv_data);
    assert(memcmp(packet, forwarder.b, KEY_SIZE) == 0);
    VoucherSubmission saved;
    assert(parse_voucher_submission(&saved, packet + KEY_SIZE, VOUCHER_SUBMISSION_SIZE) > 0);
    assert(memcmp(saved.voucher.source_peer_key.b, source.b, KEY_SIZE) == 0);
    mdb_txn_abort(txn);
    close_lmdb(db);
}

static auto package_path(const std::string& dir, const Key& owner, const HashT& label) {
    HashT locator;
    blob_locator(&locator, &label, &owner);
    char name[2 * HASH_SIZE + 1];
    sodium_bin2hex(name, sizeof(name), locator.b, HASH_SIZE);
    return std::filesystem::path(dir) / "fs/f_tree/blobs" / name;
}

static HashT store_package(const std::string& dir, const Key& owner,
                           std::span<const uint8_t> bytes, bool corrupt = false) {
    Hasher hasher = new_hasher();
    hash_update(&hasher, bytes.data(), bytes.size());
    HashT package = hash_finalize(&hasher);
    auto path = package_path(dir, owner, package);
    std::filesystem::create_directories(path.parent_path());
    std::ofstream file(path, std::ios::binary);
    file.write(reinterpret_cast<const char*>(package.b), HASH_SIZE);
    file.write(reinterpret_cast<const char*>(bytes.data()), bytes.size());
    if (corrupt) {
        file.seekp(-1, std::ios::end);
        file.put(static_cast<char>(bytes.back() ^ 1));
    }
    assert(file);
    return package;
}

static void read_peer_bytes(peer::Networker& source, int fd, uint8_t* bytes, size_t size) {
    for (int pass = 0; pass < 1000 && size; ++pass) {
        assert(peer::poll_once(source, 5));
        ssize_t n = recv(fd, bytes, size, MSG_DONTWAIT);
        if (n > 0) {
            bytes += n;
            size -= n;
        } else {
            assert(n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK));
        }
    }
    assert(!size);
}

static void check_voucher_fulfillment(peer::Networker& alice, peer::Networker& bob,
                                      const Voucher& voucher, std::span<const uint8_t> bytes) {
    constexpr PeerRequestID id = peer::REQUEST_SLOTS;
    ConnID a, b;
    auto connect = [&] {
        int sockets[2];
        assert(socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sockets) == 0);
        int capacity = 4096;
        assert(setsockopt(sockets[0], SOL_SOCKET, SO_SNDBUF, &capacity, sizeof(capacity)) == 0);
        a = peer::attach(alice, sockets[0], bob.identity_.pub, true);
        b = peer::attach(bob, sockets[1], alice.identity_.pub, false);
        assert(a && b);
        for (int pass = 0; pass < 20 && !peer::ready(alice, a); ++pass) {
            assert(peer::poll_once(alice, 5) && peer::poll_once(bob, 5));
        }
        assert(peer::ready(alice, a) && peer::ready(bob, b));

        uint8_t wire[VOUCHER_SIZE];
        assert(marshal_voucher(wire, &voucher) == sizeof(wire));
        auto& recipient = bob.connections_[b];
        assert(peer::queue_frame(bob, recipient, peer::PEER_VOUCHER_REDEEM, id, wire, sizeof(wire)));
        assert(peer::write_frame(bob, recipient) && recipient.writes.empty());
    };
    auto pump_source = [&](auto done) {
        for (int pass = 0; pass < 100 && !done(); ++pass) {
            assert(peer::poll_once(alice, 5));
        }
        assert(done());
    };
    auto start_partial = [&] {
        connect();
        auto& source = alice.connections_[a];
        pump_source([&] { return !source.writes.empty(); });
        assert(peer::poll_once(alice, 5) && !source.writes.empty());
        auto& partial = source.writes.front();
        assert(partial.sent && partial.packet.body_cursor_ > 0 &&
               partial.packet.body_cursor_ < BUFF_1M);
        assert(!source.requests[id % peer::REQUEST_SLOTS].waiting_for_storage);
    };

    connect();
    auto& interrupted = alice.connections_[a];
    auto& opening = interrupted.requests[id % peer::REQUEST_SLOTS];
    pump_source([&] { return opening.waiting_for_storage; });
    peer::close_connection(alice, interrupted);
    peer::close_connection(bob, bob.connections_[b]);
    assert(opening.handler == peer::HandlerID::FulfillVoucher);
    pump_source([&] { return opening.handler == peer::HandlerID::None; });

    // An immediate retry proves the late FS reply was settled and the voucher no longer busy.
    start_partial();
    auto& blocked = alice.connections_[a];
    auto& blocked_read = blocked.requests[id % peer::REQUEST_SLOTS];
    peer::close_connection(bob, bob.connections_[b]);
    pump_source([&] { return blocked.fd < 0 && blocked_read.handler == peer::HandlerID::None; });

    start_partial();
    auto& source = alice.connections_[a];
    auto& destination = bob.connections_[b];
    auto& serving = source.requests[id % peer::REQUEST_SLOTS];

    while (!bytes.empty()) {
        size_t chunk_size = std::min<size_t>(BUFF_1M, bytes.size());
        std::vector<uint8_t> ciphertext(chunk_size);
        Vec buffer{.b = ciphertext.data(), .cap = chunk_size};
        Packet frame(&buffer);
        read_peer_bytes(alice, destination.fd, frame.prefix_, Packet::PREFIX_LEN);
        PktCode code;
        frame.get_code(&code);
        assert(frame.request_id() == id);
        PktCode expected = chunk_size == bytes.size() ? peer::PEER_VOUCHER_FINAL_CHUNK
                                                      : peer::PEER_VOUCHER_CHUNK;
        assert(code == expected);
        read_peer_bytes(alice, destination.fd, buffer.b, chunk_size);
        assert(frame.decrypt_body(destination.rx) == 0 && buffer.len == chunk_size);
        assert(memcmp(buffer.b, bytes.data(), chunk_size) == 0);
        bytes = bytes.subspan(chunk_size);
    }
    pump_source([&] { return serving.handler == peer::HandlerID::None; });

    // A cancel can reach the source after it sent the final chunk and closed the file.
    auto reason = peer::VoucherRedeemError::Denied;
    assert(peer::queue_frame(bob, destination, peer::PEER_VOUCHER_CANCEL, id, &reason, sizeof(reason)));
    assert(peer::write_frame(bob, destination) && destination.writes.empty());
    uint8_t acknowledgment;
    Vec buffer{.b = &acknowledgment, .cap = 1};
    Packet frame(&buffer);
    read_peer_bytes(alice, destination.fd, frame.prefix_, Packet::PREFIX_LEN);
    PktCode code;
    frame.get_code(&code);
    assert(code == peer::PEER_VOUCHER_CANCEL && frame.request_id() == id);
    read_peer_bytes(alice, destination.fd, buffer.b, buffer.cap);
    assert(frame.decrypt_body(destination.rx) == 0 && buffer.len == 1);
    assert(acknowledgment == static_cast<uint8_t>(reason));

    peer::close_connection(alice, source);
    peer::close_connection(bob, destination);
}

enum class ExpectedVoucherState { Ready, Deferred, Dropped };

struct ExpectedVoucher {
    FSVoucherID id;
    HashT digest;
    ExpectedVoucherState state;
};

static void check_voucher_redemption(peer::Networker& alice, peer::Networker& bob,
                                    const char* dir, const ExpectedVoucher& valid,
                                    const ExpectedVoucher& corrupt, const FSVoucherID& recovered,
                                    const HashT& package, std::span<const uint8_t> bytes) {
    using peer::Clock;
    using peer::VoucherRedemption;
    auto pump_until = [&](auto done) {
        for (int pass = 0; pass < 150 && !done(); ++pass) {
            assert(peer::poll_once(alice, 5) && peer::poll_once(bob, 5));
        }
        assert(done());
    };

    ConnID a, b;
    auto connect = [&] {
        int sockets[2];
        assert(socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sockets) == 0);
        a = peer::attach(alice, sockets[0], bob.identity_.pub, true);
        b = peer::attach(bob, sockets[1], alice.identity_.pub, false);
        assert(a && b);
        pump_until([&] { return peer::ready(alice, a) && peer::ready(bob, b); });
    };
    auto deadline = [] { return Clock::now() + std::chrono::seconds(5); };
    auto path = package_path(dir, valid.id.recipient, valid.digest);

    connect();
    VoucherRedemption interrupted;
    assert(peer::redeem_voucher(bob, b, valid.id, interrupted, deadline()));
    pump_until([&] { return bob.connections_[b].read_paused; });
    assert(!std::filesystem::exists(path));
    peer::close_connection(bob, bob.connections_[b]);
    pump_until([&] { return interrupted != VoucherRedemption::Pending && !peer::ready(alice, a); });
    assert(interrupted == VoucherRedemption::Disconnected);
    for (const auto& file : std::filesystem::directory_iterator(path.parent_path())) {
        assert(!file.path().filename().string().starts_with(".upload-"));
    }
    assert(!std::filesystem::exists(path));

    connect();
    VoucherRedemption rejected;
    assert(peer::redeem_voucher(bob, b, corrupt.id, rejected, deadline()));
    pump_until([&] { return rejected != VoucherRedemption::Pending; });
    assert(rejected == VoucherRedemption::Retry);
    assert(!std::filesystem::exists(package_path(dir, corrupt.id.recipient, corrupt.digest)));

    VoucherRedemption stored;
    assert(peer::redeem_voucher(bob, b, valid.id, stored, deadline()));
    pump_until([&] { return stored != VoucherRedemption::Pending; });
    assert(stored == VoucherRedemption::Stored);

    std::ifstream file(path, std::ios::binary);
    assert(file && std::filesystem::file_size(path) == HASH_SIZE + bytes.size());
    HashT hash;
    std::vector<uint8_t> stored_bytes(bytes.size());
    file.read(reinterpret_cast<char*>(hash.b), HASH_SIZE);
    file.read(reinterpret_cast<char*>(stored_bytes.data()), stored_bytes.size());
    assert(file && hash == package && memcmp(stored_bytes.data(), bytes.data(), bytes.size()) == 0);

    // The recipient already has this package and the signed source is a different peer.
    VoucherRedemption existing;
    assert(peer::redeem_voucher(bob, b, recovered, existing, deadline()));
    pump_until([&] { return existing != VoucherRedemption::Pending; });
    assert(existing == VoucherRedemption::Stored);
    peer::close_connection(alice, alice.connections_[a]);
    peer::close_connection(bob, bob.connections_[b]);
}

static void check_voucher_states(const char* dir, std::span<const ExpectedVoucher> vouchers) {
    LMDB* db = new_lmdb((std::string(dir) + "/fs/lmdb").c_str(), 0);
    assert(db);
    MDB_txn* txn = start_rd_txn(db);
    for (const auto& voucher : vouchers) {
        uint8_t key[1 + KEY_SIZE + HASH_SIZE] = {'I'};
        memcpy(key + 1, voucher.id.recipient.b, KEY_SIZE);
        memcpy(key + 1 + KEY_SIZE, voucher.id.packet_hash.b, HASH_SIZE);
        MDB_val id{sizeof(key), key}, record;
        bool deferred = voucher.state == ExpectedVoucherState::Deferred;
        assert(mdb_get(txn, db->dbi_, &id, &record) == (deferred ? 0 : MDB_NOTFOUND));
        if (deferred) {
            assert(record.mv_size == FS_VOUCHER_OFFER_SIZE + sizeof(uint64_t));
            uint64_t retry_at;
            const auto* bytes = static_cast<const uint8_t*>(record.mv_data);
            memcpy(&retry_at, bytes + FS_VOUCHER_OFFER_SIZE, sizeof(retry_at));
            assert(be64toh(retry_at) > static_cast<uint64_t>(time(nullptr)));
        }

        key[0] = 'R';
        memcpy(key + 1 + KEY_SIZE, voucher.digest.b, HASH_SIZE);
        bool ready = voucher.state == ExpectedVoucherState::Ready;
        assert(mdb_get(txn, db->dbi_, &id, &record) == (ready ? 0 : MDB_NOTFOUND));
        if (ready) {
            assert(record.mv_size == 2 * sizeof(uint64_t) + VOUCHER_SUBMISSION_SIZE);
            const auto* packet = static_cast<const uint8_t*>(record.mv_data) + 2 * sizeof(uint64_t);
            Hasher hasher = new_hasher();
            hash_update(&hasher, packet, VOUCHER_SUBMISSION_SIZE);
            assert(hash_finalize(&hasher) == voucher.id.packet_hash);
        }
    }
    mdb_txn_abort(txn);
    close_lmdb(db);
}

static void check_inbox_delivery(peer::Networker& alice, ConnID id, peer::Networker& bob,
                                 Actor& rpc, const KeyPair& sender, const KeyPair& recipient) {
    auto send = [&](const InboxRecord& record, InboxDeliveryStatus expected) {
        peer::InboxDelivery delivery;
        auto deadline = peer::Clock::now() + std::chrono::seconds(3);
        assert(peer::send_inbox_delivery(alice, id, record, delivery, deadline));
        while (delivery.result == peer::RequestResult::Pending && peer::Clock::now() < deadline) {
            assert(peer::poll_once(alice, 5) && peer::poll_once(bob, 5));
        }
        assert(delivery.result == peer::RequestResult::Complete && delivery.status == expected);
    };

    InboxRecord invite{.kind = INBOX_FEED_INVITATION};
    invite.contact_permission = {
        .giver = recipient.pub, .recipient = sender.pub, .kind = PERMISSION_CONTACT, .nonce = {{1}},
    };
    invite.invitation = {
        .sender = sender.pub, .recipient = recipient.pub, .expires_at = static_cast<uint64_t>(time(nullptr)) + 60,
    };
    HashT contact = hash_perm(&invite.contact_permission);
    assert(sign_hash(&recipient.priv, &invite.contact_permission.signature, &contact) == 0);
    HashT invitation = hash_feed_invitation(&invite.invitation);
    assert(sign_hash(&sender.priv, &invite.invitation.signature, &invitation) == 0);
    send(invite, INBOX_DELIVERY_DENIED); // Signed but unregistered.
    update_permissions(rpc, recipient, {&contact, 1});

    auto invalid = invite;
    invalid.contact_permission.signature.b[0] ^= 1;
    send(invalid, INBOX_DELIVERY_DENIED);
    invalid = invite;
    invalid.invitation.signature.b[0] ^= 1;
    send(invalid, INBOX_DELIVERY_DENIED);
    invalid.invitation.expires_at = 1;
    invitation = hash_feed_invitation(&invalid.invitation);
    assert(sign_hash(&sender.priv, &invalid.invitation.signature, &invitation) == 0);
    send(invalid, INBOX_DELIVERY_DENIED);
    send(invite, INBOX_DELIVERY_STORED);
    send(invite, INBOX_DELIVERY_STORED);

    InboxRecord reply = invite;
    reply.kind = INBOX_FEED_REPLY;
    reply.feed_permission = {
        .giver = sender.pub, .recipient = recipient.pub, .kind = PERMISSION_FEED, .contact_hash = {{2}},
    };
    HashT feed = hash_perm(&reply.feed_permission);
    assert(sign_hash(&sender.priv, &reply.feed_permission.signature, &feed) == 0);
    send(reply, INBOX_DELIVERY_DENIED); // A reply must return an invitation going the other way.
    reply.invitation.sender = recipient.pub;
    reply.invitation.recipient = sender.pub;
    invitation = hash_feed_invitation(&reply.invitation);
    assert(sign_hash(&recipient.priv, &reply.invitation.signature, &invitation) == 0);
    invalid = reply;
    invalid.feed_permission.signature.b[0] ^= 1;
    send(invalid, INBOX_DELIVERY_DENIED);
    send(reply, INBOX_DELIVERY_STORED);

    // Two distinct records exhaust the contact quota. An exact retry still succeeds.
    invite.invitation.nonce.b[0]++;
    invitation = hash_feed_invitation(&invite.invitation);
    assert(sign_hash(&sender.priv, &invite.invitation.signature, &invitation) == 0);
    send(invite, INBOX_DELIVERY_FULL);
    send(reply, INBOX_DELIVERY_STORED);
    update_permissions(rpc, recipient, {&contact, 1}, REQUEST_REVOKE_PERMISSIONS);
    send(reply, INBOX_DELIVERY_DENIED);
}

static void check_stored_inbox(const char* dir, const Key& owner) {
    LMDB* db = new_lmdb((std::string(dir) + "/fs/lmdb").c_str(), 0);
    assert(db);
    MDB_txn* txn = start_rd_txn(db);
    uint8_t id[1 + KEY_SIZE + sizeof(uint64_t)]{'b'};
    memcpy(id + 1, owner.b, KEY_SIZE);
    id[sizeof(id) - 1] = 1;
    MDB_val key{sizeof(id), id}, value;
    assert(mdb_get(txn, db->dbi_, &key, &value) == 0);
    assert(value.mv_size == INBOX_BLOCK_HEADER_SIZE + INBOX_INVITATION_SIZE + INBOX_REPLY_SIZE);
    const auto* records = static_cast<const uint8_t*>(value.mv_data) + INBOX_BLOCK_HEADER_SIZE;
    InboxRecord record;
    assert(parse_inbox_record(&record, records, INBOX_INVITATION_SIZE) == INBOX_INVITATION_SIZE);
    assert(record.kind == INBOX_FEED_INVITATION);
    assert(parse_inbox_record(&record, records + INBOX_INVITATION_SIZE, INBOX_REPLY_SIZE) == INBOX_REPLY_SIZE);
    assert(record.kind == INBOX_FEED_REPLY);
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
    std::vector<uint8_t> ciphertext(BUFF_1M + 123);
    randombytes_buf(ciphertext.data(), ciphertext.size());
    const auto package = store_package(alice_dir, sender.pub, ciphertext);
    const auto corrupt = store_package(alice_dir, sender.pub, std::span(ciphertext).first(4096), true);
    const auto existing = store_package(dir, recipient.pub, std::span(ciphertext).subspan(4096, 4096));
    std::array<HashT, 3> scheduled_packages;
    for (size_t i = 0; i < scheduled_packages.size() - 1; ++i) {
        auto bytes = std::span(ciphertext).subspan((i + 2) * 4096, 4096);
        scheduled_packages[i] = store_package(alice_dir, sender.pub, bytes);
    }
    scheduled_packages.back() = scheduled_packages[1]; // Two vouchers offer the same ciphertext.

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

    FSConfig storage{.concurrent_sessions = 4, .allotted_space = 2 * BUFF_1M, .data_dir = dir,
                     .inbox_limits = {.contact_messages = 2}};
    ActorThread* worker = start_fs(fs, &storage);
    FSConfig alice_storage{.concurrent_sessions = 4, .data_dir = alice_dir.c_str(),
                           .peer_key = alice_key.pub};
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
    update_permissions(*rpc, recipient, hashes);

    offer.voucher.sender = sender.pub;
    offer.voucher.recipient = recipient.pub;
    offer.voucher.source_peer_key = source_peer.pub;
    offer.voucher.package_size = 1024;
    offer.voucher.expires_at = time(nullptr) + 60;
    offer.voucher.permission_hash = hashes[1];
    HashT signature_hash = hash_voucher(&offer.voucher);
    assert(sign_hash(&sender.priv, &offer.voucher.signature, &signature_hash) == 0);

    std::array<HashT, 4> queued;
    std::array<ExpectedVoucher, 8> redeemed;
    uint64_t unrouted_expiry;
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
        check_inbox_delivery(alice, a, bob, *rpc, sender, recipient);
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

        Voucher redeem = offer.voucher;
        redeem.source_peer_key = alice_key.pub;
        redeem.package_hash = package;
        redeem.source_label = package;
        redeem.package_size = ciphertext.size();
        HashT redeem_hash = hash_voucher(&redeem);
        assert(sign_hash(&sender.priv, &redeem.signature, &redeem_hash) == 0);
        check_voucher_fulfillment(alice, bob, redeem, ciphertext);

        auto admit_for_redemption = [&](Voucher voucher, VoucherSubmission submission) {
            HashT digest = hash_voucher(&voucher);
            assert(sign_hash(&sender.priv, &voucher.signature, &digest) == 0);
            submission.voucher = voucher;
            peer::VoucherOffer accepted;
            assert(peer::offer_voucher(alice, a, submission, accepted,
                                       peer::Clock::now() + std::chrono::seconds(3)));
            pump_until([&] { return accepted.result == RequestResult::Complete; });
            assert(accepted.status == VOUCHER_OFFER_SAVED);
            return FSVoucherID{voucher.recipient, accepted.hash};
        };
        auto admitted = admit_for_redemption(redeem, offer);
        redeemed[0] = {admitted, hash_voucher(&redeem), ExpectedVoucherState::Ready};

        VoucherSubmission revocable = offer;
        revocable.feed.nonce.b[0] ^= 1;
        HashT revoked_hash = hash_perm(&revocable.feed);
        assert(sign_hash(&recipient.priv, &revocable.feed.signature, &revoked_hash) == 0);
        update_permissions(*rpc, recipient, {&revoked_hash, 1});

        std::vector<uint8_t> canceled_bytes(BUFF_1M + BUFF_1M / 2);
        randombytes_buf(canceled_bytes.data(), canceled_bytes.size());
        Voucher revoked = redeem;
        revoked.package_hash = store_package(alice_dir, sender.pub, canceled_bytes);
        revoked.source_label = revoked.package_hash;
        revoked.package_size = canceled_bytes.size();
        revoked.permission_hash = revoked_hash;
        auto revoked_offer = admit_for_redemption(revoked, revocable);

        Voucher survivor = redeem;
        auto surviving_bytes = std::span(ciphertext).subspan(6 * 4096, 4096);
        survivor.package_hash = store_package(alice_dir, sender.pub, surviving_bytes);
        survivor.source_label = survivor.package_hash;
        survivor.package_size = surviving_bytes.size();
        auto surviving_offer = admit_for_redemption(survivor, offer);
        redeemed[6] = {surviving_offer, hash_voucher(&survivor), ExpectedVoucherState::Ready};

        // Pause at the first chunk, then revoke one of two downloads on this connection.
        using peer::VoucherRedemption;
        VoucherRedemption canceled, stored;
        auto transfer_deadline = peer::Clock::now() + std::chrono::seconds(5);
        auto canceled_id = peer::redeem_voucher(bob, b, revoked_offer, canceled, transfer_deadline);
        assert(canceled_id);
        pump_until([&] { return bob.connections_[b].read_paused; });
        auto& source_request = alice.connections_[a].requests[canceled_id % peer::REQUEST_SLOTS];
        assert(source_request.handler == peer::HandlerID::FulfillVoucher);
        assert(peer::redeem_voucher(bob, b, surviving_offer, stored, transfer_deadline));
        update_permissions(*rpc, recipient, {&revoked_hash, 1}, REQUEST_REVOKE_PERMISSIONS);

        // FS discards the partial file even before the source sends another chunk.
        auto canceled_path = package_path(dir, recipient.pub, hash_voucher(&revoked));
        assert(!std::filesystem::exists(canceled_path));
        for (const auto& file : std::filesystem::directory_iterator(canceled_path.parent_path())) {
            assert(!file.path().filename().string().starts_with(".upload-"));
        }
        pump_until([&] {
            return canceled != VoucherRedemption::Pending && stored != VoucherRedemption::Pending;
        });
        assert(canceled == VoucherRedemption::Denied && stored == VoucherRedemption::Stored);
        assert(source_request.handler == peer::HandlerID::None);
        assert(peer::ready(alice, a) && peer::ready(bob, b));
        auto reused = peer::ping(bob, b, ping, transfer_deadline);
        assert(reused && reused % peer::REQUEST_SLOTS == canceled_id % peer::REQUEST_SLOTS);
        pump_until([&] { return ping.result == RequestResult::Complete; });

        // A new voucher can use the same source file. Deleting it stops this unfinished read.
        Voucher deleted = revoked;
        deleted.permission_hash = hashes[1];
        auto deleted_offer = admit_for_redemption(deleted, offer);
        VoucherRedemption source_deleted;
        auto delete_deadline = peer::Clock::now() + std::chrono::seconds(5);
        assert(peer::redeem_voucher(bob, b, deleted_offer, source_deleted, delete_deadline));
        pump_until([&] { return bob.connections_[b].read_paused; });
        delete_package(*alice_rpc, sender, deleted.source_label);
        assert(!std::filesystem::exists(package_path(alice_dir, sender.pub, deleted.source_label)));
        pump_until([&] { return source_deleted != VoucherRedemption::Pending; });
        assert(source_deleted == VoucherRedemption::Missing && peer::ready(bob, b));
        auto deleted_path = package_path(dir, recipient.pub, hash_voucher(&deleted));
        assert(!std::filesystem::exists(deleted_path));
        for (const auto& file : std::filesystem::directory_iterator(deleted_path.parent_path())) {
            assert(!file.path().filename().string().starts_with(".upload-"));
        }

        redeem.package_hash = corrupt;
        redeem.source_label = corrupt;
        redeem.package_size = 4096;
        auto admitted_corrupt = admit_for_redemption(redeem, offer);
        redeemed[1] = {admitted_corrupt, hash_voucher(&redeem), ExpectedVoucherState::Deferred};
        Voucher recover = redeem;
        recover.package_hash = existing;
        recover.source_label = existing;
        recover.source_peer_key = source_peer.pub;
        auto admitted_existing = admit_for_redemption(recover, offer);
        redeemed[2] = {admitted_existing, hash_voucher(&recover), ExpectedVoucherState::Ready};
        std::filesystem::rename(package_path(dir, recipient.pub, existing),
                                package_path(dir, recipient.pub, redeemed[2].digest));
        check_voucher_redemption(alice, bob, dir, redeemed[0], redeemed[1], admitted_existing,
                                 package, ciphertext);
        // Repeating an offer while it is ready must leave the pending row absent.
        assert(admit_for_redemption(recover, offer).packet_hash == admitted_existing.packet_hash);

        for (size_t i = 0; i < scheduled_packages.size(); ++i) {
            redeem.package_hash = scheduled_packages[i];
            redeem.source_label = scheduled_packages[i];
            ++redeem.expires_at;
            redeemed[3 + i] = {admit_for_redemption(redeem, offer), hash_voucher(&redeem),
                               ExpectedVoucherState::Ready};
        }

        Voucher missing = redeem;
        missing.source_label.b[0] ^= 1;
        assert(!std::filesystem::exists(package_path(alice_dir, sender.pub, missing.source_label)));
        auto missing_offer = admit_for_redemption(missing, offer);
        redeemed.back() = {missing_offer, hash_voucher(&missing), ExpectedVoucherState::Dropped};
        peer::close_connection(alice, alice.connections_[a]);
        pump_until([&] { return !peer::ready(bob, b); });

        // Bob dials the signed source with a two-job limit and no client-triggered redemption.
        uint16_t source_port = 0;
        assert(peer::listen_peer(alice, nullptr, source_port));
        peer::trust_peer(alice, bob_key.pub);
        assert(peer::set_peer_address(bob, alice_key.pub, "127.0.0.1", source_port));
        peer::enable_redemptions(bob, 2);
        size_t largest_batch = 0;
        bool missing_finished = false;
        const auto scheduled = std::span(redeemed).subspan(3, scheduled_packages.size());
        pump_until([&] {
            const auto& queue = bob.redemptions_;
            largest_batch = std::max(largest_batch, queue.count);
            assert(queue.count <= 2);
            auto jobs = std::span(queue.jobs).first(queue.count);
            missing_finished |= std::any_of(jobs.begin(), jobs.end(), [&](const auto& job) {
                return job.phase == peer::RedemptionPhase::Done &&
                       job.result == VoucherRedemption::Missing &&
                       job.entry.id.packet_hash == missing_offer.packet_hash;
            });
            bool finished = std::all_of(jobs.begin(), jobs.end(), [](const auto& job) {
                return job.phase == peer::RedemptionPhase::Done;
            });
            return missing_finished && finished && !queue.pulling && key_is_zero(&queue.cursor.recipient) &&
                queue.next_pull > peer::Clock::now() &&
                std::all_of(scheduled.begin(), scheduled.end(), [&](const ExpectedVoucher& voucher) {
                    return std::filesystem::exists(package_path(dir, recipient.pub, voucher.digest));
                });
        });
        assert(largest_batch == 2);

        uint16_t port = 0;
        assert(peer::listen_peer(bob, nullptr, port));
        peer::trust_peer(bob, alice_key.pub);
        assert(peer::set_peer_address(alice, bob_key.pub, "127.0.0.1", port));

        // Use a fresh package hash so the TCP exchange must save a new record on Bob.
        offer.voucher.package_hash.b[0] = 1;
        HashT hash = hash_voucher(&offer.voucher);
        assert(sign_hash(&sender.priv, &offer.voucher.signature, &hash) == 0);
        VoucherSubmission unrouted = offer;
        unrouted.voucher.recipient = source_peer.pub;
        unrouted_expiry = time(nullptr) + 20;
        unrouted.voucher.expires_at = unrouted_expiry;
        hash = hash_voucher(&unrouted.voucher);
        assert(sign_hash(&sender.priv, &unrouted.voucher.signature, &hash) == 0);

        // With no route, the live offer retries by expiry and the expired one is removed locally.
        VoucherSubmission expired = unrouted;
        expired.voucher.expires_at = 1;
        hash = hash_voucher(&expired.voucher);
        assert(sign_hash(&sender.priv, &expired.voucher.signature, &hash) == 0);
        queued = queue_offers(*alice_rpc, sender, {offer, invalid, unrouted, expired});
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
    check_outbox(alice_dir, sender.pub, queued, unrouted_expiry);
    check_stored_inbox(dir, recipient.pub);
    check_incoming_offer(dir, recipient.pub, queued[0], alice_key.pub, source_peer.pub);
    check_voucher_states(dir, redeemed);
    delete_sz(alice_node);
    delete_sz(node);
    std::filesystem::remove_all(dir);
}
