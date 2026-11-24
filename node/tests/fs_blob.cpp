/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "sz_node/fs.h"
#include "sz_node/sz.h"
#include "accounts.h"
#include "vouchers.h"
#include "sz_node/utils/db.h"
#include "sz_common/buffers.h"
#include "sz_common/crypto.h"
#include "sz_common/hash.h"
#include "sz_common/requests/requests.h"
#include <cassert>
#include <cstdlib>
#include <ctime>
#include <filesystem>
#include <optional>
#include <sodium.h>
#include <span>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>
#include <utility>
#include <vector>

static constexpr Key source_peer{{2}};
static constexpr size_t package_size = 2 * BUFF_1M + 32 * 1024;
static constexpr size_t put_limit = 3 * BUFF_1M;

struct BlobActorTest {
    SZT* node = new_sz();
    Actor* rpc;
    Actor* peer;
    ActorThread* fs;
    std::thread router;
    EventBuffer* events = new_event_buffer(2);
    MsgBuffer* incoming = new_msg_buffer(4);
    MsgBuffer* outgoing = new_msg_buffer(4);

    explicit BlobActorTest(const char* root) {
        assert(node && events && incoming && outgoing);
        ActorConfig fs_actor = default_actor_config(ACTOR_FS, 8);
        ActorConfig rpc_actor = default_actor_config(ACTOR_RPC, 8);
        rpc = new_actor(node, &rpc_actor);
        ActorConfig peer_actor = default_actor_config(ACTOR_P2P, 8);
        peer = new_actor(node, &peer_actor);
        Actor* actor = new_actor(node, &fs_actor);
        assert(rpc && peer && actor);

        FSConfig config{
            .msgs_cap = 4, .map_size = 4 * 1024 * 1024,
            .concurrent_sessions = 4, .allotted_space = 7 * BUFF_1M,
            .data_dir = root,
            .max_put_bytes = put_limit,
            .peer_key = source_peer,
        };
        fs = start_fs(actor, &config);
        assert(fs);
        router = std::thread([this] { assert(run(node) == 0); });
    }

    ~BlobActorTest() {
        stop(node);
        router.join();
        wait_on_actor_thread(fs);
        delete fs;
        delete_sz(node);
        delete_event_buffer(events);
        delete_msg_buffer(incoming);
        delete_msg_buffer(outgoing);
    }

    std::vector<uint8_t> exchange(int code, ConnID id, int expected = 0,
                                  std::span<const uint8_t> bytes = {}, Vec** chunk = nullptr,
                                  Actors from = ACTOR_RPC) {
        Actor* actor = from == ACTOR_P2P ? peer : rpc;
        Vec* input = chunk ? std::exchange(*chunk, nullptr) : nullptr;
        if (!bytes.empty()) {
            assert(!input);
            input = new_vec(bytes.size());
            assert(input && vec_write(input, bytes.data(), bytes.size()));
        }
        poll_actor(actor, events, incoming, outgoing, 0);
        assert(!incoming->size_);
        Msg* msg = consume_msg(outgoing);
        assert(msg);
        *msg = Msg{.too = ACTOR_FS, .from = from, .reliable = true, .id = id, .code = code,
                   .priority = PRIORITY_WORK, .data = input};
        update_actor(actor, &incoming->cursor_, &outgoing->cursor_);

        bool returned = false;
        bool received = expected == 0;
        std::vector<uint8_t> response;
        for (int i = 0; i < 5 && (!returned || !received); i++) {
            poll_actor(actor, events, incoming, outgoing, 1000);
            assert(events->size >= 0);
            while (Msg* reply = consume_msg(incoming)) {
                assert(reply->too == from);
                if (reply->is_wiped) {
                    bool ownership_transferred = code == FS_BLOB_NEXT || code == FS_BLOB_ABORT;
                    assert(!returned && reply->from == from);
                    assert(reply->data == (ownership_transferred ? nullptr : input));
                    assert(reply->id == id && reply->code == (expected ? expected : code));
                    returned = true;
                } else {
                    assert(!received && reply->from == ACTOR_FS && reply->id == id);
                    assert(reply->code == expected);
                    received = true;
                    if (chunk) {
                        *chunk = std::exchange(reply->data, nullptr);
                        assert(*chunk);
                    } else if (reply->data) {
                        response.assign(reply->data->b, reply->data->b + reply->data->len);
                    }
                }
                free_vec(reply->data);
                reply->data = nullptr;
            }
            update_actor(actor, &incoming->cursor_, &outgoing->cursor_);
        }
        assert(returned && received);
        return response;
    }

    std::vector<uint8_t> request(const Request& req, ConnID id, int expected = 0,
                                 Vec** chunk = nullptr) {
        uint8_t header[BLOB_PUT_REQUEST_SIZE];
        size_t size = marshal_blob_request(header, &req);
        assert(size);
        return exchange(FS_BLOB_REQUEST, id, expected, {header, size}, chunk);
    }
};

static void check_read_chunks(BlobActorTest& test, ConnID id, Vec*& chunk,
                              std::span<const uint8_t> bytes, Actors from = ACTOR_RPC) {
    size_t prefix = from == ACTOR_RPC ? BLOB_GET_HEADER_SIZE : 0;
    Vec* first = chunk;
    for (int i = 0; i < 3; i++) {
        assert(chunk->cap == BUFF_1M && chunk->len > prefix);
        size_t len = chunk->len - prefix;
        assert(len <= bytes.size());
        assert(memcmp(chunk->b + prefix, bytes.data(), len) == 0);
        bytes = bytes.subspan(len);
        if (i < 2) {
            test.exchange(FS_BLOB_NEXT, id, i == 0 ? FS_BLOB_MORE : FS_BLOB_REPLY, {}, &chunk, from);
            assert((chunk == first) == (i == 1));
            prefix = 0;
        }
    }
    assert(bytes.empty());
}

static void expect_get(BlobActorTest& test, const Request& put, ConnID id,
                       std::span<const uint8_t> bytes) {
    Request get = put;
    get.kind = REQUEST_BLOB_GET;
    Vec* chunk = nullptr;
    test.request(get, id, FS_BLOB_MORE, &chunk);
    uint64_t size;
    HashT hash;
    assert(chunk->len > BLOB_GET_HEADER_SIZE);
    assert(parse_blob_get_header(&hash, &size, chunk->b, BLOB_GET_HEADER_SIZE) == 0);
    assert(hash == put.data.blob.ciphertext_hash && size == bytes.size());

    check_read_chunks(test, id, chunk, bytes);
    test.exchange(FS_BLOB_NEXT, id, 0, {}, &chunk);
}

static void expect_put_status(const std::vector<uint8_t>& reply, BlobPutStatus expected) {
    BlobPutStatus status;
    assert(parse_blob_put_response(&status, reply.data(), reply.size()) == 0);
    assert(status == expected);
}

static void check_voucher_reads(BlobActorTest& test, const Request& put,
                                const KeyPair& sender, const Key& bob, const Key& carol,
                                std::span<const uint8_t> bytes) {
    Voucher voucher{
        .sender = sender.pub, .recipient = bob,
        .package_hash = put.data.blob.ciphertext_hash, .package_size = bytes.size(),
        .expires_at = static_cast<uint64_t>(time(nullptr)) + 1800, .source_peer_key = source_peer,
        .source_label = put.data.blob.label,
    };
    auto redeem = [&](Voucher ticket, ConnID id, int expected, Vec** chunk = nullptr,
                      bool bad_signature = false) {
        HashT digest = hash_voucher(&ticket);
        assert(sign_hash(&sender.priv, &ticket.signature, &digest) == 0);
        if (bad_signature) {
            ticket.signature.b[0] ^= 1;
        }
        uint8_t input[VOUCHER_SIZE];
        assert(marshal_voucher(input, &ticket) == sizeof(input));
        test.exchange(FS_VOUCHER_REDEEM, id, expected, input, chunk, ACTOR_P2P);
    };

    redeem(voucher, 9, FS_BLOB_DENIED, nullptr, true);
    Voucher invalid = voucher;
    invalid.expires_at = 1;
    redeem(invalid, 9, FS_BLOB_DENIED);
    invalid = voucher;
    invalid.source_peer_key.b[0] ^= 1;
    redeem(invalid, 9, FS_BLOB_DENIED);
    invalid = voucher;
    invalid.package_size++;
    redeem(invalid, 9, FS_BLOB_DENIED);
    invalid = voucher;
    invalid.package_hash.b[0] ^= 1;
    redeem(invalid, 9, FS_BLOB_DENIED);
    invalid = voucher;
    invalid.source_label.b[0] ^= 1;
    redeem(invalid, 9, FS_VOUCHER_REDEEM_MISSING);

    Request get = put;
    get.kind = REQUEST_BLOB_GET;
    Vec* http = nullptr;
    Vec* bob_chunk = nullptr;
    Vec* carol_chunk = nullptr;
    test.request(get, 9, FS_BLOB_MORE, &http);
    redeem(voucher, 9, FS_BLOB_MORE, &bob_chunk);
    redeem(voucher, 10, FS_VOUCHER_REDEEM_BUSY);
    Voucher second = voucher;
    second.recipient = carol;
    redeem(second, 10, FS_BLOB_MORE, &carol_chunk);
    test.exchange(FS_BLOB_ABORT, 9, 0, {}, &http);

    check_read_chunks(test, 9, bob_chunk, bytes, ACTOR_P2P);
    // The voucher stays busy until the network actor returns the final buffer.
    redeem(voucher, 11, FS_VOUCHER_REDEEM_BUSY);
    test.exchange(FS_BLOB_NEXT, 9, 0, {}, &bob_chunk, ACTOR_P2P);
    redeem(voucher, 11, FS_BLOB_MORE, &bob_chunk);
    test.exchange(FS_BLOB_ABORT, 11, 0, {}, &bob_chunk, ACTOR_P2P);
    redeem(voucher, 11, FS_BLOB_MORE, &bob_chunk);
    test.exchange(FS_BLOB_ABORT, 11, 0, {}, &bob_chunk, ACTOR_P2P);

    check_read_chunks(test, 10, carol_chunk, bytes, ACTOR_P2P);
    test.exchange(FS_BLOB_NEXT, 10, 0, {}, &carol_chunk, ACTOR_P2P);
}

static void check_read_during_replace(BlobActorTest& test, const Request& put, const KeyPair& keys,
                                       const std::vector<uint8_t>& bytes) {
    Request get = put;
    get.kind = REQUEST_BLOB_GET;
    Vec* chunk = nullptr;
    test.request(get, 9, FS_BLOB_MORE, &chunk);

    auto replacement = bytes;
    replacement[0] ^= 1;
    Request update = put;
    Hasher hasher = new_hasher();
    hash_update(&hasher, replacement.data(), replacement.size());
    update.data.blob.ciphertext_hash = hash_finalize(&hasher);
    assert(sign_blob_request(&update, &keys.priv) == 0);
    test.request(update, 10);
    test.exchange(FS_BLOB_DATA, 10, 0, replacement);
    expect_put_status(test.exchange(FS_BLOB_END, 10, FS_BLOB_REPLY), BLOB_PUT_STORED);

    check_read_chunks(test, 9, chunk, bytes);

    // The old file still uses disk space while the read handle is open.
    Request large = update;
    large.data.blob.ciphertext_size = put_limit;
    assert(sign_blob_request(&large, &keys.priv) == 0);
    expect_put_status(test.request(large, 11, FS_BLOB_REPLY), BLOB_PUT_REJECTED);
    test.exchange(FS_BLOB_NEXT, 9, 0, {}, &chunk);
    test.request(large, 11);
    test.exchange(FS_BLOB_ABORT, 11);

    // The PUT ceiling is independent of the space available for staging.
    large.data.blob.ciphertext_size++;
    assert(sign_blob_request(&large, &keys.priv) == 0);
    expect_put_status(test.request(large, 11, FS_BLOB_REPLY), BLOB_PUT_REJECTED);
    expect_get(test, update, 9, replacement);
}

static void queue_outbox(BlobActorTest& test, const KeyPair& owner) {
    uint8_t bytes[VOUCHER_BATCH_HEADER_SIZE + 9 * VOUCHER_SUBMISSION_SIZE + SIGNATURE_SIZE];
    Request request{};
    request.kind = REQUEST_QUEUE_VOUCHERS;
    request.data.voucher_batch = {.owner = owner.pub, .count = 9};
    assert(marshal_voucher_batch_request(bytes, &request) == VOUCHER_BATCH_HEADER_SIZE);
    for (size_t i = 0; i < 9; ++i) {
        uint8_t* packet = bytes + VOUCHER_BATCH_HEADER_SIZE + i * VOUCHER_SUBMISSION_SIZE;
        memset(packet, i, VOUCHER_SUBMISSION_SIZE);
    }
    assert(sign_voucher_batch_request(bytes, sizeof(bytes), &owner.priv) == 0);
    auto reply = test.exchange(FS_VOUCHER_BATCH, 20, FS_BLOB_REPLY, bytes);
    VoucherBatchStatus status;
    assert(parse_voucher_batch_response(&status, reply.data(), reply.size()) == 0);
    assert(status == VOUCHER_BATCH_QUEUED);
}

static void check_outbox(BlobActorTest& test, const KeyPair& owner, bool restarted) {
    constexpr size_t voucher_retries = 20;
    FSOutboxPull page_request{.limit = FS_OUTBOX_PAGE_CAP, .next_owner = true};
    auto pull = [&] {
        return test.exchange(FS_OUTBOX_PULL, 21, FS_OUTBOX_REPLY,
            {reinterpret_cast<const uint8_t*>(&page_request), sizeof(page_request)},
            nullptr, ACTOR_P2P);
    };
    auto update = [&](const FSOutboxID& id, uint64_t retry_at) {
        FSOutboxUpdate value{.id = id, .retry_at = retry_at};
        assert(test.exchange(FS_OUTBOX_UPDATE, 22, FS_OUTBOX_REPLY,
            {reinterpret_cast<const uint8_t*>(&value), sizeof(value)}, nullptr, ACTOR_P2P).empty());
    };

    auto reply = pull();
    FSOutboxPage page;
    assert(reply.size() == sizeof(page) + FS_OUTBOX_PAGE_CAP * sizeof(FSOutboxEntry));
    memcpy(&page, reply.data(), sizeof(page));
    assert(page.count == FS_OUTBOX_PAGE_CAP && page.more == !restarted);
    FSOutboxEntry entry;
    memcpy(&entry, reply.data() + sizeof(page), sizeof(entry));
    assert(entry.id.owner == owner.pub);
    for (size_t i = 0; i < page.count; ++i) {
        FSOutboxEntry item;
        memcpy(&item, reply.data() + sizeof(page) + i * sizeof(item), sizeof(item));
        Hasher hasher = new_hasher();
        hash_update(&hasher, item.packet, sizeof(item.packet));
        HashT hash = hash_finalize(&hasher);
        assert(hash_is_equal(&hash, &item.id.packet_hash));
    }
    if (restarted) {
        // The last queued voucher already used all but one retry before restart.
        auto last = page.next;
        update(last, 1);
        assert(pull().size() == sizeof(page) + FS_OUTBOX_PAGE_CAP * sizeof(FSOutboxEntry));
        update(last, 1);
        assert(pull().size() == sizeof(page) + (FS_OUTBOX_PAGE_CAP - 1) * sizeof(FSOutboxEntry));
        return;
    }

    // Deleting the cursor entry must still allow a pull of the entry after it.
    page_request.after = page.next;
    page_request.next_owner = false;
    update(page.next, 0);
    update(page.next, 0);
    reply = pull();
    assert(reply.size() == sizeof(page) + sizeof(FSOutboxEntry));
    memcpy(&page, reply.data(), sizeof(page));
    assert(page.count == 1 && !page.more);

    // Restore the removed packet and defer a different one across restart.
    queue_outbox(test, owner);
    update(entry.id, UINT64_MAX);
    for (size_t retry = 1; retry < voucher_retries; ++retry) {
        update(page.next, 1);
    }
    queue_outbox(test, owner); // Requeuing an exact packet preserves its retry time and count.
}

static void check_deleted_package_vouchers(BlobActorTest& test, const KeyPair& owner) {
    const HashT deleted{{0x41}}, retained{{0x42}};
    constexpr size_t voucher_count = 4;
    std::array<FSOutboxID, voucher_count> ids;
    uint8_t bytes[VOUCHER_BATCH_HEADER_SIZE + voucher_count * VOUCHER_SUBMISSION_SIZE + SIGNATURE_SIZE];
    Request request{.kind = REQUEST_QUEUE_VOUCHERS,
                    .data = {.voucher_batch = {.owner = owner.pub, .count = voucher_count}}};
    assert(marshal_voucher_batch_request(bytes, &request) == VOUCHER_BATCH_HEADER_SIZE);

    VoucherSubmission submission{};
    submission.contact.kind = PERMISSION_CONTACT;
    submission.feed.kind = PERMISSION_FEED;
    submission.voucher.sender = owner.pub;
    for (size_t i = 0; i < ids.size(); ++i) {
        // Two vouchers for the deleted copy, one on another node, and one for another label.
        submission.voucher.source_peer_key = i == 2 ? Key{{0x51}} : source_peer;
        submission.voucher.source_label = i == 3 ? retained : deleted;
        submission.voucher.expires_at = 4000000000ULL + i;
        uint8_t* packet = bytes + VOUCHER_BATCH_HEADER_SIZE + i * VOUCHER_SUBMISSION_SIZE;
        assert(marshal_voucher_submission(packet, &submission) == VOUCHER_SUBMISSION_SIZE);
        Hasher hash = new_hasher();
        hash_update(&hash, packet, VOUCHER_SUBMISSION_SIZE);
        ids[i] = {owner.pub, hash_finalize(&hash)};
    }
    assert(sign_voucher_batch_request(bytes, sizeof(bytes), &owner.priv) == 0);
    auto queued = test.exchange(FS_VOUCHER_BATCH, 27, FS_BLOB_REPLY, bytes);
    VoucherBatchStatus status;
    assert(parse_voucher_batch_response(&status, queued.data(), queued.size()) == 0);
    assert(status == VOUCHER_BATCH_QUEUED);

    FSOutboxPull pull{.after = {.owner = owner.pub}, .limit = FS_OUTBOX_PAGE_CAP};
    auto pull_vouchers = [&] {
        return test.exchange(FS_OUTBOX_PULL, 28, FS_OUTBOX_REPLY,
                             {reinterpret_cast<const uint8_t*>(&pull), sizeof(pull)}, nullptr, ACTOR_P2P);
    };
    auto page = pull_vouchers();
    assert(page.size() == sizeof(FSOutboxPage) + ids.size() * sizeof(FSOutboxEntry));

    FSOutboxUpdate defer{.id = ids[1], .retry_at = UINT64_MAX};
    test.exchange(FS_OUTBOX_UPDATE, 29, FS_OUTBOX_REPLY,
                  {reinterpret_cast<const uint8_t*>(&defer), sizeof(defer)}, nullptr, ACTOR_P2P);

    Request erase{.kind = REQUEST_BLOB_DELETE, .data = {.blob = {.owner = owner.pub, .label = deleted}}};
    assert(sign_blob_request(&erase, &owner.priv) == 0);
    assert(test.request(erase, 30, FS_BLOB_REPLY).empty());

    // A stale update would make the deferred voucher eligible again if it still existed.
    defer.retry_at = 1;
    test.exchange(FS_OUTBOX_UPDATE, 29, FS_OUTBOX_REPLY,
                  {reinterpret_cast<const uint8_t*>(&defer), sizeof(defer)}, nullptr, ACTOR_P2P);

    page = pull_vouchers();
    assert(page.size() == sizeof(FSOutboxPage) + 2 * sizeof(FSOutboxEntry));
    bool retained_remote = false;
    bool retained_label = false;
    for (size_t i = 0; i < 2; ++i) {
        FSOutboxEntry entry;
        memcpy(&entry, page.data() + sizeof(FSOutboxPage) + i * sizeof(entry), sizeof(entry));
        assert(entry.id.owner == owner.pub);
        retained_remote |= hash_is_equal(&entry.id.packet_hash, &ids[2].packet_hash);
        retained_label |= hash_is_equal(&entry.id.packet_hash, &ids[3].packet_hash);
    }
    assert(retained_remote && retained_label);
}

static std::optional<uintmax_t> staged_size(const std::filesystem::path& store) {
    std::optional<uintmax_t> size;
    for (const auto& entry : std::filesystem::directory_iterator(store)) {
        if (entry.path().filename().string().starts_with(".upload-")) {
            assert(!size);
            size = entry.file_size();
        }
    }
    return size;
}

static void check_incoming_offer(
    BlobActorTest& test, const KeyPair& sender, const KeyPair& recipient,
    const std::filesystem::path& store, std::span<const uint8_t> ciphertext, bool restarted
) {
    VoucherSubmission offer{};
    offer.contact.kind = PERMISSION_CONTACT;
    offer.feed.kind = PERMISSION_FEED;
    offer.contact.giver = offer.feed.giver = recipient.pub;
    offer.contact.recipient = offer.feed.recipient = sender.pub;
    HashT hashes[2] = {hash_perm(&offer.contact), {}};
    offer.feed.contact_hash = hashes[0];
    hashes[1] = hash_perm(&offer.feed);
    assert(sign_hash(&recipient.priv, &offer.contact.signature, &hashes[0]) == 0);
    assert(sign_hash(&recipient.priv, &offer.feed.signature, &hashes[1]) == 0);

    Voucher& voucher = offer.voucher;
    voucher.sender = sender.pub;
    voucher.recipient = recipient.pub;
    voucher.source_peer_key = {{2}};
    Hasher package_hasher = new_hasher();
    hash_update(&package_hasher, ciphertext.data(), ciphertext.size());
    voucher.package_hash = hash_finalize(&package_hasher);
    voucher.package_size = ciphertext.size();
    voucher.expires_at = 4000000000ULL;
    voucher.permission_hash = hashes[1];
    HashT digest = hash_voucher(&voucher);
    assert(sign_hash(&sender.priv, &voucher.signature, &digest) == 0);

    auto update_hashes = [&](RequestKind kind, HashT* entries, uint32_t count,
                             FSBlobMessage code = FS_PERMISSION_BATCH) {
        Request request{};
        request.kind = kind;
        request.data.hash_batch = {.owner = recipient.pub, .hashes = entries, .count = count};
        assert(sign_hash_batch_request(&request, &recipient.priv) == 0);
        uint8_t bytes[HASH_BATCH_REQUEST_BASE_SIZE + 2 * HASH_SIZE];
        size_t size = marshal_hash_batch_request(bytes, &request);
        auto reply = test.exchange(code, 23, FS_BLOB_REPLY, {bytes, size});
        HashBatchStatus status;
        assert(parse_hash_batch_response(&status, kind, reply.data(), reply.size()) == 0);
        assert(status == HASH_BATCH_APPLIED);
    };
    auto submit = [&](VoucherOfferStatus expected) {
        uint8_t input[FS_VOUCHER_OFFER_SIZE] = {1}; // The peer key is outside the offer hash.
        assert(marshal_voucher_submission(input + KEY_SIZE, &offer) == VOUCHER_SUBMISSION_SIZE);
        auto reply = test.exchange(
            FS_VOUCHER_OFFER, 24, FS_VOUCHER_OFFER_REPLY, input, nullptr, ACTOR_P2P
        );
        VoucherOfferStatus status;
        HashT packet_hash;
        assert(parse_voucher_offer_reply(&status, &packet_hash, reply.data(), reply.size()) == 0);
        Hasher hasher = new_hasher();
        hash_update(&hasher, input + KEY_SIZE, VOUCHER_SUBMISSION_SIZE);
        HashT actual = hash_finalize(&hasher);
        assert(status == expected && hash_is_equal(&packet_hash, &actual));
        return FSVoucherID{recipient.pub, actual};
    };

    constexpr ConnID redemption = 25;
    if (!restarted) {
        submit(VOUCHER_OFFER_DENIED);
        update_hashes(REQUEST_NEW_PERMISSIONS, hashes, 2);
        voucher.signature.b[0] ^= 1;
        submit(VOUCHER_OFFER_DENIED);
        voucher.signature.b[0] ^= 1;

        auto first = submit(VOUCHER_OFFER_SAVED);
        const auto* id = reinterpret_cast<const uint8_t*>(&first);
        auto staged = test.exchange(
            FS_VOUCHER_STAGE, redemption, FS_VOUCHER_STAGED, {id, sizeof(first)}, nullptr, ACTOR_P2P
        );
        assert(staged.size() == VOUCHER_SIZE);
        test.exchange(FS_BLOB_DATA, redemption, 0, ciphertext.first(BUFF_1M), nullptr, ACTOR_P2P);
        return;
    }

    const FSRedemptionPull pull{.limit = 1};
    const auto* pull_bytes = reinterpret_cast<const uint8_t*>(&pull);
    auto pull_pending = [&] {
        return test.exchange(
            FS_REDEMPTION_PULL, 26, FS_REDEMPTION_PAGE, {pull_bytes, sizeof(pull)}, nullptr, ACTOR_P2P
        );
    };
    auto pending = pull_pending();
    FSRedemptionPage page;
    FSRedemptionEntry entry;
    assert(pending.size() == sizeof(page) + sizeof(entry));
    memcpy(&page, pending.data(), sizeof(page));
    memcpy(&entry, pending.data() + sizeof(page), sizeof(entry));
    assert(page.count == 1 && entry.id.recipient == recipient.pub &&
           entry.package_label == digest);

    for (HashT& hash : hashes) {
        update_hashes(REQUEST_REVOKE_PERMISSIONS, &hash, 1);
        submit(VOUCHER_OFFER_DENIED);
        update_hashes(REQUEST_NEW_PERMISSIONS, &hash, 1);
    }

    // Restart the queued redemption from byte zero. The staging file contains just its hash prefix.
    const auto* id = reinterpret_cast<const uint8_t*>(&entry.id);
    auto staged = test.exchange(
        FS_VOUCHER_STAGE, redemption, FS_VOUCHER_STAGED, {id, sizeof(entry.id)}, nullptr, ACTOR_P2P
    );
    assert(staged.size() == VOUCHER_SIZE && staged_size(store) == HASH_SIZE);
    test.exchange(FS_BLOB_DATA, redemption, 0, ciphertext.first(BUFF_1M), nullptr, ACTOR_P2P);
    test.exchange(FS_BLOB_DATA, redemption, 0, ciphertext.subspan(BUFF_1M, BUFF_1M), nullptr, ACTOR_P2P);
    test.exchange(FS_BLOB_END, redemption, FS_VOUCHER_STORED,
                  ciphertext.subspan(2 * BUFF_1M), nullptr, ACTOR_P2P);
    assert(!staged_size(store));

    Request get{.data = {.blob = {.owner = recipient.pub, .label = digest,
                                  .ciphertext_hash = voucher.package_hash}}};
    expect_get(test, get, redemption, ciphertext);
    pending = pull_pending();
    assert(pending.size() == sizeof(page));
    memcpy(&page, pending.data(), sizeof(page));
    assert(page.count == 0);

    Request inbox{.kind = REQUEST_VOUCHER_INBOX_GET, .data = {.inbox = {.owner = recipient.pub}}};
    assert(sign_inbox_request(&inbox, &recipient.priv) == 0);
    uint8_t inbox_request[INBOX_GET_REQUEST_SIZE];
    assert(marshal_inbox_request(inbox_request, &inbox) == sizeof(inbox_request));
    auto reply = test.exchange(FS_VOUCHER_INBOX_GET, 26, FS_BLOB_REPLY, inbox_request);
    InboxResponse response;
    assert(reply.size() >= INBOX_GET_RESPONSE_SIZE);
    assert(parse_inbox_response(&response, inbox.kind, reply.data(), INBOX_GET_RESPONSE_SIZE) == 0);
    assert(response.status == INBOX_RESPONSE_OK && !response.has_older);
    assert(response.page_size == INBOX_BLOCK_HEADER_SIZE + VOUCHER_SUBMISSION_SIZE);
    assert(reply.size() == INBOX_GET_RESPONSE_SIZE + response.page_size);
    VoucherSubmission delivered;
    auto* packet = reply.data() + INBOX_GET_RESPONSE_SIZE + INBOX_BLOCK_HEADER_SIZE;
    assert(parse_voucher_submission(&delivered, packet, VOUCHER_SUBMISSION_SIZE) == VOUCHER_SUBMISSION_SIZE);
    assert(hash_voucher(&delivered.voucher) == digest);

    // A ready voucher shares the same capacity with pending offers.
    Voucher ready = voucher;
    auto next_voucher = [&] {
        ++voucher.expires_at;
        HashT hash = hash_voucher(&voucher);
        assert(sign_hash(&sender.priv, &voucher.signature, &hash) == 0);
    };
    for (size_t pending = 1; pending < 1024; ++pending) {
        next_voucher();
        submit(VOUCHER_OFFER_SAVED);
    }
    submit(VOUCHER_OFFER_SAVED); // A duplicate pending offer still receives its acknowledgment.
    next_voucher();
    submit(VOUCHER_OFFER_DENIED);

    // A full queue retains the ready record. Acknowledging it opens one slot.
    std::swap(voucher, ready);
    submit(VOUCHER_OFFER_SAVED);
    update_hashes(REQUEST_VOUCHER_INBOX_ACK, &digest, 1, FS_VOUCHER_INBOX_ACK);
    // A replay acknowledges the old voucher without taking the slot just freed by ACK.
    submit(VOUCHER_OFFER_SAVED);
    voucher = ready;
    submit(VOUCHER_OFFER_SAVED);
}

static void check_receipt_expiry(const char* root, const Key& owner) {
    auto path = std::filesystem::path(root) / "fs/lmdb";
    LMDB* db = new_lmdb(path.c_str(), 0);
    assert(db);

    const HashT digest{{0x53}};
    const auto old = voucher_receipt_key(41, owner, digest);
    const auto due = voucher_receipt_key(42, owner, digest);
    const auto live = voucher_receipt_key(43, owner, digest);
    MDB_txn* txn = start_txn(db);
    assert(txn);
    for (const auto* key : {&old, &due, &live}) {
        assert(put(db, key->data(), key->size(), key->data(), 0, txn) == 0);
    }
    assert(mdb_txn_commit(txn) == 0);

    expire_voucher_receipts(db, 42);
    txn = start_rd_txn(db);
    assert(txn);
    assert(exists(db, old.data(), old.size(), txn) == MDB_NOTFOUND);
    assert(exists(db, due.data(), due.size(), txn) == MDB_NOTFOUND);
    assert(exists(db, live.data(), live.size(), txn) == 0);
    mdb_txn_abort(txn);
    close_lmdb(db);
}

int main() {
    char root[] = "/tmp/sz-fs-blob-XXXXXX";
    assert(mkdtemp(root));
    assert(sodium_init() >= 0);
    KeyPair keys{}, other{}, unregistered{};
    assert(crypto_sign_keypair(keys.pub.b, keys.priv.b) == 0);
    assert(crypto_sign_keypair(other.pub.b, other.priv.b) == 0);
    assert(crypto_sign_keypair(unregistered.pub.b, unregistered.priv.b) == 0);
    assert(fs_enroll_account(root, "alice", &keys.pub) == FS_ACCOUNT_ENROLLED);
    assert(fs_enroll_account(root, "bob", &other.pub) == FS_ACCOUNT_ENROLLED);
    assert(fs_enroll_account(root, "alice", &unregistered.pub) == FS_ACCOUNT_EXISTS);
    assert(fs_enroll_account(root, "alias", &other.pub) == FS_ACCOUNT_EXISTS);
    const auto store = std::filesystem::path(root) / "fs/f_tree/blobs";
    {
        LocalAccounts locals;
        assert(load_accounts(locals, root));
        assert(locals.by_username.at("alice") == keys.pub);
        assert(locals.by_key.at(other.pub) == "bob");
        assert(!locals.by_username.contains("alias"));
        assert(!locals.by_key.contains(unregistered.pub));
    }

    std::vector<uint8_t> bytes(package_size);
    randombytes_buf(bytes.data(), bytes.size());
    Hasher hasher = new_hasher();
    hash_update(&hasher, bytes.data(), bytes.size());
    Request put{};
    put.kind = REQUEST_BLOB_PUT;
    HashT package_hash = hash_finalize(&hasher);
    put.data.blob = BlobRequest{.owner = keys.pub, .label = package_hash,
                               .ciphertext_hash = package_hash,
                               .ciphertext_size = bytes.size()};
    assert(sign_blob_request(&put, &keys.priv) == 0);

    // Use a fresh process for the second startup and its shutdown state.
    pid_t writer = fork();
    assert(writer >= 0);
    if (writer == 0) {
        {
            BlobActorTest test(root);
            queue_outbox(test, keys);
            check_outbox(test, keys, false);
            auto chunks = std::span<const uint8_t>(bytes);
            test.request(put, 1);
            test.exchange(FS_BLOB_DATA, 1, 0, chunks.first(12 * 1024));
            test.exchange(FS_BLOB_DATA, 1, 0, chunks.subspan(12 * 1024, 16 * 1024));
            test.exchange(FS_BLOB_DATA, 1, 0, chunks.subspan(28 * 1024));
            expect_put_status(test.exchange(FS_BLOB_END, 1, FS_BLOB_REPLY), BLOB_PUT_STORED);

            Request bad = put;
            bad.data.blob.signature.b[0] ^= 1;
            expect_put_status(test.request(bad, 2, FS_BLOB_REPLY), BLOB_PUT_REJECTED);
            bad = put;
            bad.data.blob.owner = unregistered.pub;
            assert(sign_blob_request(&bad, &unregistered.priv) == 0);
            expect_put_status(test.request(bad, 2, FS_BLOB_REPLY), BLOB_PUT_REJECTED);
            test.request(put, 3);
            test.exchange(FS_BLOB_DATA, 3, 0, chunks.first(1024));
            expect_put_status(test.exchange(FS_BLOB_END, 3, FS_BLOB_REPLY), BLOB_PUT_REJECTED);

            bad = put;
            bad.data.blob.ciphertext_hash.b[0] ^= 1;
            assert(sign_blob_request(&bad, &keys.priv) == 0);
            test.request(bad, 4);
            test.exchange(FS_BLOB_DATA, 4, 0, chunks.first(BUFF_1M));
            test.exchange(FS_BLOB_DATA, 4, 0, chunks.subspan(BUFF_1M));
            expect_put_status(test.exchange(FS_BLOB_END, 4, FS_BLOB_REPLY), BLOB_PUT_REJECTED);

            Request missing = put;
            missing.kind = REQUEST_BLOB_GET;
            missing.data.blob.owner = other.pub;
            auto reply = test.request(missing, 5, FS_BLOB_REPLY);
            BlobGetStatus status;
            assert(parse_blob_get_response(&status, reply.data(), reply.size()) == 0);
            assert(status == BLOB_GET_NOT_FOUND);

            check_incoming_offer(test, keys, other, store, bytes, false);
            // Leave the interrupted redemption for startup cleanup in the next process.
            _exit(0);
        }
    }

    int status;
    assert(waitpid(writer, &status, 0) == writer && WIFEXITED(status) && WEXITSTATUS(status) == 0);
    assert(staged_size(store) == HASH_SIZE + BUFF_1M);
    {
        BlobActorTest test(root);
        assert(!staged_size(store));
        check_outbox(test, keys, true);
        expect_get(test, put, 6, bytes);
        check_voucher_reads(test, put, keys, other.pub, unregistered.pub, bytes);
        check_read_during_replace(test, put, keys, bytes);

        Request erase = put;
        erase.kind = REQUEST_BLOB_DELETE;
        assert(sign_blob_request(&erase, &keys.priv) == 0);
        assert(test.request(erase, 7, FS_BLOB_REPLY).empty());
        erase.kind = REQUEST_BLOB_GET;
        auto reply = test.request(erase, 8, FS_BLOB_REPLY);
        BlobGetStatus get_status;
        assert(parse_blob_get_response(&get_status, reply.data(), reply.size()) == 0);
        assert(get_status == BLOB_GET_NOT_FOUND);

        auto tiny = std::span<const uint8_t>(bytes).first(64);
        Request small = put;
        Hasher hash = new_hasher();
        hash_update(&hash, tiny.data(), tiny.size());
        small.data.blob.ciphertext_hash = hash_finalize(&hash);
        small.data.blob.ciphertext_size = tiny.size();
        assert(sign_blob_request(&small, &keys.priv) == 0);
        test.request(small, 8);
        test.exchange(FS_BLOB_DATA, 8, 0, tiny);
        expect_put_status(test.exchange(FS_BLOB_END, 8, FS_BLOB_REPLY), BLOB_PUT_STORED);

        small.kind = REQUEST_BLOB_GET;
        Vec* chunk = nullptr;
        test.request(small, 8, FS_BLOB_REPLY, &chunk);
        assert(chunk->cap == BUFF_512 && chunk->len == BLOB_GET_HEADER_SIZE + tiny.size());
        assert(memcmp(chunk->b + BLOB_GET_HEADER_SIZE, tiny.data(), tiny.size()) == 0);
        test.exchange(FS_BLOB_NEXT, 8, 0, {}, &chunk);

        check_incoming_offer(test, keys, other, store, bytes, true);
        check_deleted_package_vouchers(test, other);
    }
    check_receipt_expiry(root, other.pub);
    std::filesystem::remove_all(root);
}
