/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "sz_node/http.h"
#include "../storage/inbox.h"
#include "sz_node/fs.h"
#include "sz_node/sz.h"
#include "sz_node/utils/identity.h"
#include "sz_common/buffers.h"
#include "sz_common/crypto.h"
#include "sz_common/hash.h"
#include "sz_common/requests/requests.h"
#include <algorithm>
#include <array>
#include <cassert>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <endian.h>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <lmdb.h>
#include <netinet/in.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>
#include <poll.h>
#include <signal.h>
#include <sodium.h>
#include <span>
#include <string>
#include <string_view>
#include <sys/epoll.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>

#ifdef SZ_TEST_CLIENT
#include "node_login.h"
#endif

static int connect_http(uint16_t port, int receive_buffer = 0) {
    int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    assert(fd >= 0);
    if (receive_buffer) {
        assert(setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &receive_buffer, sizeof(receive_buffer)) == 0);
    }
    timeval timeout{.tv_sec = 2};
    assert(setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) == 0);
    sockaddr_in addr{.sin_family = AF_INET, .sin_port = htons(port),
                     .sin_addr = {htonl(INADDR_LOOPBACK)}};
    assert(connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0);
    return fd;
}

static void send_request(int fd, std::string_view bytes) {
    while (!bytes.empty()) {
        ssize_t n = send(fd, bytes.data(), bytes.size(), MSG_NOSIGNAL);
        assert(n > 0);
        bytes.remove_prefix(n);
    }
}

static void send_http_chunk(int fd, std::string_view bytes) {
    char length[32];
    int size = std::snprintf(length, sizeof(length), "%zx\r\n", bytes.size());
    assert(size > 0 && static_cast<size_t>(size) < sizeof(length));
    send_request(fd, {length, static_cast<size_t>(size)});
    send_request(fd, bytes);
    send_request(fd, "\r\n");
}

static std::string read_response(int fd) {
    std::string response;
    char bytes[128];
    for (;;) {
        ssize_t n = recv(fd, bytes, sizeof(bytes), 0);
        assert(n >= 0);
        if (n == 0) {
            close(fd);
            return response;
        }
        response.append(bytes, n);
    }
}

static void check_socket_event_tag(Actor* actor) {
    int pair[2];
    assert(socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, pair) == 0);
    EpollEvent event{.events = EPOLLIN, .fd = pair[0], .tag = 42};
    assert(ctl_epoll(actor, &event, EPOLL_CTL_ADD) == 0);
    event.tag = 43;
    assert(ctl_epoll(actor, &event, EPOLL_CTL_MOD) == 0);
    assert(write(pair[1], "x", 1) == 1);

    EventBuffer* events = new_event_buffer(2);
    MsgBuffer* incoming = new_msg_buffer(2);
    MsgBuffer* outgoing = new_msg_buffer(2);
    assert(events && incoming && outgoing);
    poll_actor(actor, events, incoming, outgoing, 1000);
    assert(events->size == 1);
    assert(events->events[0].fd == pair[0] && events->events[0].tag == 43);
    close(pair[0]);
    close(pair[1]);
    delete_event_buffer(events);
    delete_msg_buffer(incoming);
    delete_msg_buffer(outgoing);
}

static std::string put_header(const KeyPair& owner, const HashT& label, std::string_view bytes) {
    Hasher hasher = new_hasher();
    hash_update(&hasher, reinterpret_cast<const uint8_t*>(bytes.data()), bytes.size());
    Request request{};
    request.kind = REQUEST_BLOB_PUT;
    request.data.blob = BlobRequest{
        .owner = owner.pub, .label = label, .ciphertext_hash = hash_finalize(&hasher),
        .ciphertext_size = bytes.size(),
    };
    assert(sign_blob_request(&request, &owner.priv) == 0);
    uint8_t header[BLOB_PUT_REQUEST_SIZE];
    assert(marshal_blob_request(header, &request) == sizeof(header));
    std::string http = "POST /social HTTP/1.1\r\nHost: localhost\r\nContent-Length: ";
    http += std::to_string(sizeof(header) + bytes.size()) + "\r\n\r\n";
    http.append(reinterpret_cast<const char*>(header), sizeof(header));
    return http;
}

static void wait_for_stage(const std::filesystem::path& store, bool expected) {
    for (int i = 0; i < 1000; i++) {
        bool staged = false;
        for (const auto& file : std::filesystem::directory_iterator(store)) {
            staged |= file.path().filename().string().starts_with(".upload-");
        }
        if (staged == expected) {
            return;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(2));
    }
    assert(false && "unexpected FS staging state");
}

static int post_blob_request(uint16_t port, const Request& request, int receive_buffer = 0,
                             std::string_view trailing = {}) {
    uint8_t header[BLOB_PUT_REQUEST_SIZE];
    size_t size = marshal_blob_request(header, &request);
    assert(size);
    std::string http = "POST /social HTTP/1.1\r\nHost: localhost\r\nContent-Length: ";
    http += std::to_string(size + trailing.size()) + "\r\n\r\n";

    int fd = connect_http(port, receive_buffer);
    send_request(fd, http);
    send_request(fd, {reinterpret_cast<const char*>(header), 2});
    send_request(fd, {reinterpret_cast<const char*>(header + 2), size - 2});
    send_request(fd, trailing);
    return fd;
}

static int request_blob(uint16_t port, const Key& owner, const HashT& label,
                        int receive_buffer = 0) {
    Request request{};
    request.kind = REQUEST_BLOB_GET;
    request.data.blob = BlobRequest{.owner = owner, .label = label};
    return post_blob_request(port, request, receive_buffer);
}

static std::string get_blob(uint16_t port, const Key& owner, const HashT& label) {
    auto response = read_response(request_blob(port, owner, label));
    assert(response.starts_with("HTTP/1.1 200 OK\r\n"));
    size_t body = response.find("\r\n\r\n");
    assert(body != std::string::npos);
    std::string bytes = response.substr(body + 4);
    std::string length = "\r\nContent-Length: " + std::to_string(bytes.size());
    assert(std::string_view(response).substr(0, body).ends_with(length));
    return bytes;
}

static void seed_large_blob(const std::filesystem::path& store, const Key& owner,
                            const HashT& label, uint64_t size) {
    std::filesystem::create_directories(store);
    HashT locator;
    blob_locator(&locator, &label, &owner);
    char name[2 * HASH_SIZE + 1];
    sodium_bin2hex(name, sizeof(name), locator.b, HASH_SIZE);

    // The slow-receiver test reads the size and disconnects before verifying the payload.
    HashT hash{};
    std::ofstream file(store / name, std::ios::binary);
    file.write(reinterpret_cast<const char*>(hash.b), HASH_SIZE);
    file.close();
    assert(file);
    std::filesystem::resize_file(store / name, HASH_SIZE + size);
}

static void check_download(uint16_t port, const Key& owner, const HashT& label,
                           std::string_view original) {
    auto response = get_blob(port, owner, label);
    Hasher hasher = new_hasher();
    hash_update(&hasher, reinterpret_cast<const uint8_t*>(original.data()), original.size());
    HashT hash = hash_finalize(&hasher);

    uint64_t size;
    HashT received;
    assert(response.size() == BLOB_GET_HEADER_SIZE + original.size());
    assert(parse_blob_get_header(&received, &size, reinterpret_cast<const uint8_t*>(response.data()),
                                 BLOB_GET_HEADER_SIZE) == 0);
    assert(size == original.size() && hash_is_equal(&received, &hash));
    assert(std::string_view(response).substr(BLOB_GET_HEADER_SIZE) == original);
}

static void check_upload(uint16_t port, const std::filesystem::path& store, const KeyPair& owner,
                         Actor* rpc = nullptr) {
    const HashT label{{7}};
    std::string bytes(rpc ? BUFF_1M + 128 * 1024 : 600 * 1024, '\0');
    randombytes_buf(bytes.data(), bytes.size());
    std::string header = put_header(owner, label, bytes);
    int fd = connect_http(port);
    if (rpc) {
        send_request(fd, "POST /social HTTP/1.1\r\nHost: localhost\r\n"
                         "Transfer-Encoding: chunked\r\n\r\n");
        auto request = std::string_view(header).substr(header.size() - BLOB_PUT_REQUEST_SIZE);
        send_http_chunk(fd, request.substr(0, 2));
        send_http_chunk(fd, request.substr(2));
        send_http_chunk(fd, std::string_view(bytes).substr(0, 7777));
        send_http_chunk(fd, std::string_view(bytes).substr(7777));
        send_request(fd, "0\r\n\r\n");
    } else {
        size_t split = header.size() - BLOB_PUT_REQUEST_SIZE / 2;
        send_request(fd, std::string_view(header).substr(0, split));
        send_request(fd, std::string_view(header).substr(split));
        send_request(fd, bytes);
    }
    std::string reply = read_response(fd);
    assert(reply.starts_with("HTTP/1.1 200 OK\r\n"));
    size_t body = reply.find("\r\n\r\n");
    assert(body != std::string::npos);
    body += 4;
    BlobPutStatus status;
    assert(parse_blob_put_response(&status, reinterpret_cast<const uint8_t*>(reply.data() + body),
                                   reply.size() - body) == 0 && status == BLOB_PUT_STORED);
    if (rpc) {
        auto* stats = poll_telemetry(rpc);
        // Count the PUT header and END plus one message per upload buffer.
        size_t put_messages = 2 + (bytes.size() + BUFF_1M - 1) / BUFF_1M;
        assert(stats && stats->out.work.dropped == 0);
        assert(stats->out.work.accepted == put_messages);
    }
    check_download(port, owner.pub, label, bytes);

    std::string replacement(bytes.size(), 'x');
    int abandoned = connect_http(port);
    send_request(abandoned, put_header(owner, label, replacement));
    send_request(abandoned, std::string_view(replacement).substr(0, 8192));
    wait_for_stage(store, true);

    int fast = connect_http(port);
    send_request(fast, "POST /health HTTP/1.1\r\nHost: localhost\r\n\r\n");
    assert(read_response(fast).starts_with("HTTP/1.1 200 OK\r\n"));
    close(abandoned);
    wait_for_stage(store, false);

    HashT locator;
    blob_locator(&locator, &label, &owner.pub);
    char name[2 * HASH_SIZE + 1];
    sodium_bin2hex(name, sizeof(name), locator.b, HASH_SIZE);
    std::ifstream file(store / name, std::ios::binary);
    assert(file);
    file.seekg(HASH_SIZE);
    std::string stored{std::istreambuf_iterator<char>(file), std::istreambuf_iterator<char>()};
    assert(stored == bytes);

    Request erase{};
    erase.kind = REQUEST_BLOB_DELETE;
    erase.data.blob = BlobRequest{.owner = owner.pub, .label = label};
    assert(sign_blob_request(&erase, &owner.priv) == 0);

    Request bad = erase;
    bad.data.blob.signature.b[0] ^= 1;
    assert(read_response(post_blob_request(port, bad)).starts_with("HTTP/1.1 403 Forbidden\r\n"));
    assert(read_response(post_blob_request(port, erase, 0, "x")).starts_with("HTTP/1.1 400 "));
    check_download(port, owner.pub, label, bytes);

    for (int attempt = 0; attempt < 2; ++attempt) {
        std::string deleted = read_response(post_blob_request(port, erase));
        assert(deleted.starts_with("HTTP/1.1 200 OK\r\n"));
        size_t body = deleted.find("\r\n\r\n");
        assert(body != std::string::npos);
        body += 4;
        assert(parse_blob_delete_response(
            reinterpret_cast<const uint8_t*>(deleted.data() + body), deleted.size() - body
        ) == 0);
    }
    auto missing = get_blob(port, owner.pub, label);
    assert(missing.size() == BLOB_GET_RESPONSE_SIZE);
    BlobGetStatus get_status;
    assert(parse_blob_get_response(
        &get_status, reinterpret_cast<const uint8_t*>(missing.data()),
        BLOB_GET_RESPONSE_SIZE) == 0 && get_status == BLOB_GET_NOT_FOUND);
}

static std::string lookup_account(uint16_t port, const char* username) {
    uint8_t request[ACCOUNT_REQUEST_HEADER_SIZE + ACCOUNT_USERNAME_MAX];
    size_t size = marshal_account_request(request, username);
    assert(size);
    std::string header = "POST /social HTTP/1.1\r\nHost: localhost\r\nContent-Length: ";
    header += std::to_string(size) + "\r\n\r\n";
    int fd = connect_http(port);
    send_request(fd, header);
    send_request(fd, {reinterpret_cast<const char*>(request), ACCOUNT_REQUEST_HEADER_SIZE - 1});
    send_request(fd, {reinterpret_cast<const char*>(request + ACCOUNT_REQUEST_HEADER_SIZE - 1),
                      size - ACCOUNT_REQUEST_HEADER_SIZE + 1});
    return read_response(fd);
}

static std::string post_social_bytes(uint16_t port, std::string_view body) {
    int fd = connect_http(port);
    send_request(fd, "POST /social HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n");
    send_http_chunk(fd, body.substr(0, 3));
    send_http_chunk(fd, body.substr(3));
    send_request(fd, "0\r\n\r\n");

    std::string response = read_response(fd);
    size_t header_end = response.find("\r\n\r\n");
    assert(response.starts_with("HTTP/1.1 200 ") && header_end != std::string::npos);
    return response.substr(header_end + 4);
}

static HashBatchStatus post_hash_batch(
    uint16_t port, const KeyPair& owner, RequestKind kind, std::span<HashT> hashes,
    bool corrupt = false
) {
    Request request{};
    request.kind = kind;
    request.data.hash_batch = HashBatch{
        .owner = owner.pub, .hashes = hashes.data(), .count = static_cast<uint32_t>(hashes.size()),
    };
    assert(sign_hash_batch_request(&request, &owner.priv) == 0);
    if (corrupt) {
        request.data.hash_batch.signature.b[0] ^= 1;
    }

    std::string body(HASH_BATCH_REQUEST_BASE_SIZE + hashes.size_bytes(), '\0');
    assert(marshal_hash_batch_request(reinterpret_cast<uint8_t*>(body.data()), &request) == body.size());
    auto reply = post_social_bytes(port, body);
    HashBatchStatus status;
    assert(parse_hash_batch_response(
        &status, kind, reinterpret_cast<const uint8_t*>(reply.data()), reply.size()
    ) == 0);
    return status;
}

static void seed_inbox(const char* dir, const Key& owner, const Key& sender) {
    auto path = std::filesystem::path(dir) / "fs/lmdb";
    LMDB* db = new_lmdb(path.c_str(), 4 * 1024 * 1024);
    BufferStore* buffers = new_buffer_store(nullptr);
    assert(db && buffers);
    InboxStore inbox{db};
    MDB_txn* txn;
    assert(mdb_txn_begin(db->env_, nullptr, 0, &txn) == 0);

    constexpr uint64_t day = 24 * 60 * 60;
    uint64_t now = std::time(nullptr);
    InboxRecord invite{.kind = INBOX_FEED_INVITATION};
    invite.contact_permission = {.giver = owner, .recipient = sender, .kind = PERMISSION_CONTACT};
    invite.invitation = {.sender = sender, .recipient = owner, .expires_at = now + day};
    assert(append_inbox_record(inbox, txn, buffers, owner, invite, now - day - 1) == 0);
    invite.invitation.nonce.b[0] = 1;
    assert(append_inbox_record(inbox, txn, buffers, owner, invite, now) == 0);
    invite.invitation.nonce.b[0] = 2;
    assert(append_inbox_record(inbox, txn, buffers, owner, invite, now) == 0);
    assert(append_inbox_record(inbox, txn, buffers, owner, invite, now) == 0);
    assert(mdb_txn_commit(txn) == 0);

    delete_buffer_store(buffers);
    close_lmdb(db);
}

static void check_inbox(uint16_t port, const KeyPair& owner, const KeyPair& other) {
    auto fetch = [&](const KeyPair& signer, uint64_t before, InboxResponseStatus expected) {
        Request request{.kind = REQUEST_INBOX_GET,
                        .data = {.inbox = {.owner = signer.pub, .before_block_id = before}}};
        assert(sign_inbox_request(&request, &signer.priv) == 0);
        if (expected == INBOX_RESPONSE_DENIED) {
            request.data.inbox.signature.b[0] ^= 1;
        }
        uint8_t wire[INBOX_GET_REQUEST_SIZE];
        assert(marshal_inbox_request(wire, &request) == sizeof(wire));
        auto reply = post_social_bytes(port, {reinterpret_cast<const char*>(wire), sizeof(wire)});
        const auto* bytes = reinterpret_cast<const uint8_t*>(reply.data());
        InboxResponse response;
        assert(reply.size() >= INBOX_GET_RESPONSE_SIZE);
        assert(parse_inbox_response(&response, request.kind, bytes, INBOX_GET_RESPONSE_SIZE) == 0);
        assert(response.status == expected && reply.size() == INBOX_GET_RESPONSE_SIZE + response.page_size);
        assert(!response.has_older);
        return reply.substr(INBOX_GET_RESPONSE_SIZE);
    };

    assert(fetch(owner, 0, INBOX_RESPONSE_DENIED).empty());
    assert(fetch(other, 0, INBOX_RESPONSE_OK).empty());
    auto page = fetch(owner, 0, INBOX_RESPONSE_OK);
    assert(page.size() == INBOX_BLOCK_HEADER_SIZE + 2 * INBOX_INVITATION_SIZE);
    const auto* bytes = reinterpret_cast<const uint8_t*>(page.data());
    InboxBlockHeader block;
    assert(parse_inbox_block_header(&block, bytes, page.size()) == INBOX_BLOCK_HEADER_SIZE);
    assert(block.id == 2 && block.payload_size == 2 * INBOX_INVITATION_SIZE);

    InboxRecord record;
    bytes += INBOX_BLOCK_HEADER_SIZE;
    assert(parse_inbox_record(&record, bytes, INBOX_INVITATION_SIZE) == INBOX_INVITATION_SIZE);
    assert(record.invitation.nonce.b[0] == 2);
    assert(parse_inbox_record(&record, bytes + INBOX_INVITATION_SIZE,
                              INBOX_INVITATION_SIZE) == INBOX_INVITATION_SIZE);
    assert(record.invitation.nonce.b[0] == 1);
    assert(fetch(owner, block.id, INBOX_RESPONSE_OK).empty());
}

static auto seed_ready_vouchers(const char* dir, const Key& owner) {
    auto path = std::filesystem::path(dir) / "fs/lmdb";
    std::filesystem::create_directories(path);
    MDB_env* env;
    assert(mdb_env_create(&env) == 0 && mdb_env_open(env, path.c_str(), 0, 0600) == 0);
    MDB_txn* txn;
    MDB_dbi db;
    assert(mdb_txn_begin(env, nullptr, 0, &txn) == 0 && mdb_dbi_open(txn, nullptr, 0, &db) == 0);

    // Seed the timestamp-only format from before ready-list pagination.
    std::array<HashT, VOUCHER_INBOX_PAGE_CAP + 1> hashes;
    VoucherSubmission packet{};
    packet.contact.kind = PERMISSION_CONTACT;
    packet.feed.kind = PERMISSION_FEED;
    packet.voucher.recipient = owner;
    packet.voucher.expires_at = 1; // Already-ready vouchers outlive redemption expiry.
    for (size_t i = 0; i < hashes.size(); ++i) {
        packet.voucher.package_size = i + 1;
        hashes[i] = hash_voucher(&packet.voucher);
        uint8_t key[1 + KEY_SIZE + HASH_SIZE] = {'R'};
        memcpy(key + 1, owner.b, KEY_SIZE);
        memcpy(key + 1 + KEY_SIZE, hashes[i].b, HASH_SIZE);

        uint64_t ready_at = htobe64(i + 1);
        uint8_t value[sizeof(ready_at) + VOUCHER_SUBMISSION_SIZE];
        memcpy(value, &ready_at, sizeof(ready_at));
        assert(marshal_voucher_submission(value + sizeof(ready_at), &packet) == VOUCHER_SUBMISSION_SIZE);
        MDB_val row{sizeof(key), key}, record{sizeof(value), value};
        assert(mdb_put(txn, db, &row, &record, 0) == 0);
    }
    assert(mdb_txn_commit(txn) == 0);
    mdb_env_close(env);
    return hashes;
}

static void check_ready_vouchers(uint16_t port, const KeyPair& owner, const KeyPair& other,
                                std::span<HashT> hashes) {
    auto pull = [&](const KeyPair& reader, uint64_t before, uint64_t expected, size_t count,
                    bool older = false, bool forged = false) {
        Request request{.kind = REQUEST_VOUCHER_INBOX_GET,
                        .data = {.inbox = {.owner = reader.pub, .before_block_id = before}}};
        assert(sign_inbox_request(&request, &reader.priv) == 0);
        if (forged) {
            request.data.inbox.signature.b[0] ^= 1;
        }
        uint8_t wire[INBOX_GET_REQUEST_SIZE];
        assert(marshal_inbox_request(wire, &request) == sizeof(wire));
        auto bytes = post_social_bytes(port, {reinterpret_cast<const char*>(wire), sizeof(wire)});
        const auto* body = reinterpret_cast<const uint8_t*>(bytes.data());
        InboxResponse reply;
        assert(bytes.size() >= INBOX_GET_RESPONSE_SIZE);
        assert(parse_inbox_response(&reply, request.kind, body, INBOX_GET_RESPONSE_SIZE) == 0);
        assert(reply.status == (forged ? INBOX_RESPONSE_DENIED : INBOX_RESPONSE_OK));
        assert(reply.has_older == older && bytes.size() == INBOX_GET_RESPONSE_SIZE + reply.page_size);
        if (!expected) {
            assert(!reply.page_size);
            return;
        }

        InboxBlockHeader block;
        assert(reply.page_size == INBOX_BLOCK_HEADER_SIZE + count * VOUCHER_SUBMISSION_SIZE);
        body += INBOX_GET_RESPONSE_SIZE;
        assert(parse_inbox_block_header(&block, body, INBOX_BLOCK_HEADER_SIZE) == INBOX_BLOCK_HEADER_SIZE);
        assert(block.id == expected && block.payload_size == count * VOUCHER_SUBMISSION_SIZE);
        body += INBOX_BLOCK_HEADER_SIZE;
        for (size_t i = 0; i < count; ++i) {
            VoucherSubmission packet;
            assert(parse_voucher_submission(&packet, body, VOUCHER_SUBMISSION_SIZE) == VOUCHER_SUBMISSION_SIZE);
            size_t seq = (expected - 1) * VOUCHER_INBOX_PAGE_CAP + count - i;
            assert(packet.voucher.package_size == seq);
            body += VOUCHER_SUBMISSION_SIZE;
        }
    };

    auto ack = [&](const KeyPair& reader, std::span<HashT> ids, bool forged = false) {
        return post_hash_batch(port, reader, REQUEST_VOUCHER_INBOX_ACK, ids, forged);
    };
    pull(owner, 0, 2, 1, true);
    pull(owner, 2, 1, VOUCHER_INBOX_PAGE_CAP);
    pull(owner, 1, 0, 0);
    pull(owner, 0, 0, 0, false, true);
    pull(other, 0, 0, 0);

    assert(ack(other, hashes.last(1)) == HASH_BATCH_APPLIED);
    assert(ack(owner, hashes.last(1), true) == HASH_BATCH_REJECTED);
    pull(owner, 0, 2, 1, true);
    assert(ack(owner, hashes.last(1)) == HASH_BATCH_APPLIED);
    assert(ack(owner, hashes.last(1)) == HASH_BATCH_APPLIED);
    pull(owner, 0, 1, VOUCHER_INBOX_PAGE_CAP);
    assert(ack(owner, hashes) == HASH_BATCH_APPLIED);
    pull(owner, 0, 0, 0);
}

static VoucherBatchStatus queue_vouchers(
    uint16_t port, const KeyPair& owner, uint32_t first, uint32_t count, bool corrupt = false
) {
    std::string body(VOUCHER_BATCH_HEADER_SIZE + count * VOUCHER_SUBMISSION_SIZE + SIGNATURE_SIZE, '\0');
    auto* bytes = reinterpret_cast<uint8_t*>(body.data());
    Request request{};
    request.kind = REQUEST_QUEUE_VOUCHERS;
    request.data.voucher_batch = {.owner = owner.pub, .count = count};
    assert(marshal_voucher_batch_request(bytes, &request) == VOUCHER_BATCH_HEADER_SIZE);

    VoucherSubmission packet{};
    packet.contact.kind = PERMISSION_CONTACT;
    packet.feed.kind = PERMISSION_FEED;
    packet.voucher.sender = owner.pub;
    for (uint32_t i = 0; i < count; ++i) {
        packet.voucher.expires_at = 4000000000ULL;
        packet.voucher.package_size = first + i;
        assert(marshal_voucher_submission(
            bytes + VOUCHER_BATCH_HEADER_SIZE + i * VOUCHER_SUBMISSION_SIZE, &packet
        ) == VOUCHER_SUBMISSION_SIZE);
    }
    assert(sign_voucher_batch_request(bytes, body.size(), &owner.priv) == 0);
    if (corrupt) {
        body.back() ^= 1;
    }

    auto reply = post_social_bytes(port, body);
    VoucherBatchStatus status;
    assert(parse_voucher_batch_response(
        &status, reinterpret_cast<const uint8_t*>(reply.data()), reply.size()
    ) == 0);
    return status;
}

static bool permission_registered(const char* data_dir, const Key& owner, const HashT& hash) {
    auto path = std::filesystem::path(data_dir) / "fs/lmdb";
    MDB_env* env;
    MDB_txn* txn;
    MDB_dbi db;
    assert(mdb_env_create(&env) == 0 && mdb_env_open(env, path.c_str(), MDB_RDONLY, 0) == 0);
    assert(mdb_txn_begin(env, nullptr, MDB_RDONLY, &txn) == 0);
    assert(mdb_dbi_open(txn, nullptr, 0, &db) == 0);

    Hasher hasher = new_hasher();
    hash_update(&hasher, owner.b, KEY_SIZE);
    hash_update(&hasher, hash.b, HASH_SIZE);
    HashT scoped = hash_finalize(&hasher);
    uint8_t key_bytes[1 + HASH_SIZE] = {'P'};
    memcpy(key_bytes + 1, scoped.b, HASH_SIZE);
    MDB_val key{sizeof(key_bytes), key_bytes};
    MDB_val value;
    int result = mdb_get(txn, db, &key, &value);
    assert(result == MDB_NOTFOUND || (result == 0 && value.mv_size == 0));
    mdb_txn_abort(txn);
    mdb_env_close(env);
    return result == 0;
}

static pid_t launch_node(const char* executable, const std::filesystem::path& config_path,
                         uint16_t& bound_port, uint16_t* peer_port = nullptr, bool tls = false) {
    int output[2];
    assert(pipe2(output, O_CLOEXEC) == 0);
    pid_t parent = getpid();
    pid_t child = fork();
    assert(child >= 0);
    if (child == 0) {
        // Stop the test server if an assertion ends the parent early.
        if (prctl(PR_SET_PDEATHSIG, SIGKILL) != 0 || getppid() != parent ||
            dup2(output[1], STDOUT_FILENO) < 0) {
            _exit(126);
        }
        execl(executable, executable, config_path.c_str(), nullptr);
        _exit(127);
    }

    close(output[1]);
    pollfd ready{.fd = output[0], .events = POLLIN};
    assert(poll(&ready, 1, 5000) == 1 && (ready.revents & POLLIN));
    FILE* stream = fdopen(output[0], "r");
    char line[128];
    unsigned port = 0;
    assert(stream && fgets(line, sizeof(line), stream));
    assert(std::sscanf(line, tls ? "HTTPS listening on 127.0.0.1:%u" :
                                  "HTTP listening on 127.0.0.1:%u", &port) == 1);
    assert(port && port <= UINT16_MAX);
    bound_port = static_cast<uint16_t>(port);
    assert(fgets(line, sizeof(line), stream));
    assert(std::sscanf(line, "Peer listening on 127.0.0.1:%u", &port) == 1);
    assert(port && port <= UINT16_MAX && port != bound_port);
    if (peer_port) {
        *peer_port = static_cast<uint16_t>(port);
    }
    fclose(stream);
    return child;
}

static void stop_node_process(pid_t child) {
    assert(kill(child, SIGTERM) == 0);
    int status = 0;
    assert(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0);
}

#ifdef SZ_TEST_CLIENT
static size_t post_client_request(uint16_t port, const uint8_t* request, size_t size,
                                  uint8_t* reply, size_t capacity) {
    int fd = connect_http(port);
    std::string header = "POST /social HTTP/1.1\r\nHost: localhost\r\nContent-Length: ";
    header += std::to_string(size) + "\r\n\r\n";
    send_request(fd, header);
    send_request(fd, {reinterpret_cast<const char*>(request), size});

    std::string response = read_response(fd);
    assert(response.starts_with("HTTP/1.1 200 OK\r\n"));
    size_t boundary = response.find("\r\n\r\n");
    assert(boundary != std::string::npos);
    std::string_view body = std::string_view(response).substr(boundary + 4);
    assert(body.size() <= capacity);
    memcpy(reply, body.data(), body.size());
    return body.size();
}

static void check_client_process(
    const char* executable, const char* data_dir, const KeyPair& owner, NodeClientTest test
) {
    auto path = std::filesystem::path(data_dir) / "socialz.conf";
    std::ofstream config(path);
    config << "http_port = 0\npeer_port = 0\ndata_dir = " << data_dir << '\n';
    config.close();
    assert(config && fs_enroll_account(data_dir, "alice", &owner.pub) == FS_ACCOUNT_ENROLLED);

    int cache_directory = -1;
    if (test != TEST_NODE_LOGIN) {
        auto cache = std::filesystem::path(data_dir) / "client-cache";
        assert(std::filesystem::create_directory(cache));
        cache_directory = open(cache.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        assert(cache_directory >= 0);
    }
    uint16_t port;
    pid_t process = launch_node(executable, path, port);
    check_client_node(port, &owner, post_client_request, test, cache_directory);
    stop_node_process(process);
    if (cache_directory >= 0) {
        assert(close(cache_directory) == 0);
    }
}
#endif

static void make_test_certificate(const std::filesystem::path& cert_path,
                                  const std::filesystem::path& key_path) {
    EVP_PKEY* key = EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", "prime256v1");
    X509* cert = X509_new();
    assert(key && cert && X509_set_version(cert, 2) == 1);
    assert(ASN1_INTEGER_set(X509_get_serialNumber(cert), 1) == 1);
    assert(X509_gmtime_adj(X509_getm_notBefore(cert), -60));
    assert(X509_gmtime_adj(X509_getm_notAfter(cert), 3600));
    X509_NAME* name = X509_get_subject_name(cert);
    assert(X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
        reinterpret_cast<const unsigned char*>("localhost"), -1, -1, 0) == 1);
    assert(X509_set_issuer_name(cert, name) == 1 && X509_set_pubkey(cert, key) == 1);
    X509_EXTENSION* san = X509V3_EXT_conf_nid(nullptr, nullptr, NID_subject_alt_name, "DNS:localhost");
    assert(san && X509_add_ext(cert, san, -1) == 1 && X509_sign(cert, key, EVP_sha256()) > 0);
    X509_EXTENSION_free(san);

    FILE* file = fopen(cert_path.c_str(), "w");
    assert(file && PEM_write_X509(file, cert) == 1 && fclose(file) == 0);
    file = fopen(key_path.c_str(), "w");
    assert(file && PEM_write_PrivateKey(file, key, nullptr, nullptr, 0, nullptr, nullptr) == 1 &&
           fclose(file) == 0);
    X509_free(cert);
    EVP_PKEY_free(key);
}

static std::string exchange_https(SSL_CTX* context, uint16_t port, std::string_view request,
                                  std::string_view body = {}) {
    int fd = connect_http(port);
    SSL* tls = SSL_new(context);
    assert(tls && SSL_set_fd(tls, fd) == 1 && SSL_set1_host(tls, "localhost") == 1);
    assert(SSL_connect(tls) == 1 && SSL_get_verify_result(tls) == X509_V_OK);
    size_t written;
    assert(SSL_write_ex(tls, request.data(), request.size(), &written) == 1 && written == request.size());
    if (!body.empty()) {
        assert(SSL_write_ex(tls, body.data(), body.size(), &written) == 1 && written == body.size());
    }

    std::string response;
    char bytes[4096];
    while (int n = SSL_read(tls, bytes, sizeof(bytes))) {
        assert(n > 0);
        response.append(bytes, n);
    }
    assert(SSL_get_shutdown(tls) & SSL_RECEIVED_SHUTDOWN);
    SSL_free(tls);
    close(fd);
    return response;
}

static void check_https(const char* executable, const char* dir, const KeyPair& owner) {
    auto root = std::filesystem::path(dir) / "https";
    auto site = root / "site";
    auto cert = root / "cert.pem";
    auto key = root / "key.pem";
    std::filesystem::create_directories(site / "assets");
    constexpr std::string_view index = "<script src='/assets/app.js'></script>\n";
    std::string script(64 * 1024, 'x');
    script.append(64 * 1024 + 13, 'y');
    std::ofstream(site / "index.html") << index;
    std::ofstream(site / "assets/app.js") << script;
    std::ofstream(root / "private.txt") << "private";
    std::filesystem::create_symlink(root / "private.txt", site / "escape.txt");
    std::filesystem::create_directory_symlink(root, site / "linked");
    make_test_certificate(cert, key);
    assert(fs_enroll_account(root.c_str(), "alice", &owner.pub) == FS_ACCOUNT_ENROLLED);

    auto config_path = root / "socialz.conf";
    std::ofstream config(config_path);
    config << "data_dir = " << root.string() << "\nhttp_port = 0\npeer_port = 0\n"
           << "http_bind = 127.0.0.1\nhttp_max_connections = 4\n"
           << "http_static_dir = " << site.string() << "\nhttp_tls_cert = " << cert.string()
           << "\nhttp_tls_key = " << key.string() << '\n';
    config.close();
    assert(config);

    uint16_t port;
    pid_t child = launch_node(executable, config_path, port, nullptr, true);
    SSL_CTX* context = SSL_CTX_new(TLS_client_method());
    assert(context && SSL_CTX_load_verify_locations(context, cert.c_str(), nullptr) == 1);
    SSL_CTX_set_verify(context, SSL_VERIFY_PEER, nullptr);

    int stalled = connect_http(port); // One unfinished handshake must not stall the actor.
    auto request = [&](std::string_view method, std::string_view path) {
        std::string bytes(method);
        bytes += " ";
        bytes += path;
        bytes += " HTTP/1.1\r\nHost: localhost\r\n\r\n";
        return exchange_https(context, port, bytes);
    };
    auto home = request("GET", "/");
    assert(home.starts_with("HTTP/1.1 200 ") && home.find("Content-Type: text/html") != std::string::npos);
    assert(home.ends_with(index));
    close(stalled);
    auto asset = request("GET", "/assets/app.js?v=1");
    assert(asset.find("Content-Type: text/javascript") != std::string::npos && asset.ends_with(script));
    auto head = request("HEAD", "/assets/app.js");
    assert(head == asset.substr(0, asset.find("\r\n\r\n") + 4));
    for (auto path : {"/missing", "/%2e%2e/private.txt", "/escape.txt", "/linked/private.txt"}) {
        assert(request("GET", path).starts_with("HTTP/1.1 404 "));
    }

    // Exercise the upload/read handoff with more than one storage buffer over TLS.
    HashT label{{7}};
    std::string ciphertext(BUFF_1M + 197, 'q');
    auto uploaded = exchange_https(context, port, put_header(owner, label, ciphertext), ciphertext);
    BlobPutStatus status;
    assert(uploaded.starts_with("HTTP/1.1 200 ") &&
        parse_blob_put_response(&status, reinterpret_cast<const uint8_t*>(uploaded.data() +
            uploaded.size() - BLOB_PUT_RESPONSE_SIZE), BLOB_PUT_RESPONSE_SIZE) == 0 &&
        status == BLOB_PUT_STORED);

    Request get{.kind = REQUEST_BLOB_GET, .data = {.blob = {.owner = owner.pub, .label = label}}};
    uint8_t wire[BLOB_GET_REQUEST_SIZE];
    assert(marshal_blob_request(wire, &get) == sizeof(wire));
    std::string http = "POST /social HTTP/1.1\r\nHost: localhost\r\nContent-Length: ";
    http += std::to_string(sizeof(wire)) + "\r\n\r\n";
    http.append(reinterpret_cast<const char*>(wire), sizeof(wire));
    auto downloaded = exchange_https(context, port, http);
    assert(downloaded.starts_with("HTTP/1.1 200 ") && downloaded.ends_with(ciphertext));

    SSL_CTX_free(context);
    stop_node_process(child);
}

static void check_queued_invitation(uint16_t source, uint16_t destination,
                                    const KeyPair& author, const KeyPair& reader, const Perm& contact,
                                    const std::filesystem::path& source_dir) {
    InboxRecord record{.kind = INBOX_FEED_INVITATION, .contact_permission = contact};
    record.invitation = {
        .sender = author.pub, .recipient = reader.pub, .expires_at = static_cast<uint64_t>(time(nullptr)) + 60,
    };
    HashT hash = hash_feed_invitation(&record.invitation);
    assert(sign_hash(&author.priv, &record.invitation.signature, &hash) == 0);
    uint8_t encoded[INBOX_INVITATION_SIZE];
    assert(marshal_inbox_record(encoded, &record) == sizeof(encoded));
    auto queue = [&](const SigningKey& key) {
        uint8_t bytes[INBOX_SUBMISSION_MAX_SIZE];
        size_t size = sign_inbox_submission(bytes, encoded, sizeof(encoded), &key);
        assert(size == INBOX_SUBMISSION_HEADER_SIZE + sizeof(encoded) + SIGNATURE_SIZE);
        auto reply = post_social_bytes(source, {reinterpret_cast<const char*>(bytes), size});
        InboxSubmissionStatus status;
        assert(parse_inbox_submission_reply(&status, reinterpret_cast<const uint8_t*>(reply.data()),
                                            reply.size()) == 0);
        return status;
    };
    assert(queue(reader.priv) == INBOX_SUBMISSION_DENIED);
    assert(queue(author.priv) == INBOX_SUBMISSION_QUEUED);
    assert(queue(author.priv) == INBOX_SUBMISSION_QUEUED);

    Request request{.kind = REQUEST_INBOX_GET, .data = {.inbox = {.owner = reader.pub}}};
    assert(sign_inbox_request(&request, &reader.priv) == 0);
    uint8_t pull[INBOX_GET_REQUEST_SIZE];
    assert(marshal_inbox_request(pull, &request) == sizeof(pull));
    bool arrived = false;
    for (int attempt = 0; attempt < 150 && !arrived; ++attempt) {
        auto reply = post_social_bytes(destination, {reinterpret_cast<const char*>(pull), sizeof(pull)});
        const auto* bytes = reinterpret_cast<const uint8_t*>(reply.data());
        InboxResponse page;
        assert(reply.size() >= INBOX_GET_RESPONSE_SIZE && parse_inbox_response(
            &page, request.kind, bytes, INBOX_GET_RESPONSE_SIZE) == 0 && page.status == INBOX_RESPONSE_OK);
        assert(reply.size() == INBOX_GET_RESPONSE_SIZE + page.page_size);
        if (page.page_size) {
            assert(page.page_size == INBOX_BLOCK_HEADER_SIZE + sizeof(encoded));
            bytes += INBOX_GET_RESPONSE_SIZE + INBOX_BLOCK_HEADER_SIZE;
            assert(memcmp(bytes, encoded, sizeof(encoded)) == 0);
            arrived = true;
        } else {
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
        }
    }
    assert(arrived);

    // The recipient's quota is now full. The sender must keep the next invitation for retry.
    HashT delivered = hash_inbox_record(&record);
    record.invitation.nonce.b[0]++;
    hash = hash_feed_invitation(&record.invitation);
    assert(sign_hash(&author.priv, &record.invitation.signature, &hash) == 0);
    assert(marshal_inbox_record(encoded, &record) == sizeof(encoded));
    assert(queue(author.priv) == INBOX_SUBMISSION_QUEUED);
    HashT deferred = hash_inbox_record(&record);

    MDB_env* env;
    auto path = source_dir / "fs/lmdb";
    assert(mdb_env_create(&env) == 0 && mdb_env_open(env, path.c_str(), MDB_RDONLY, 0) == 0);
    bool settled = false;
    for (int attempt = 0; attempt < 150 && !settled; ++attempt) {
        MDB_txn* txn;
        MDB_dbi db;
        assert(mdb_txn_begin(env, nullptr, MDB_RDONLY, &txn) == 0);
        assert(mdb_dbi_open(txn, nullptr, 0, &db) == 0);
        uint8_t key[1 + KEY_SIZE + HASH_SIZE]{'O'};
        memcpy(key + 1, author.pub.b, KEY_SIZE);
        memcpy(key + 1 + KEY_SIZE, delivered.b, HASH_SIZE);
        MDB_val id{sizeof(key), key}, value;
        int first = mdb_get(txn, db, &id, &value);
        memcpy(key + 1 + KEY_SIZE, deferred.b, HASH_SIZE);
        int second = mdb_get(txn, db, &id, &value);
        if (first == MDB_NOTFOUND && second == 0 && value.mv_size == sizeof(encoded) + sizeof(uint64_t)) {
            uint64_t retry_at;
            const auto* stored = static_cast<const uint8_t*>(value.mv_data);
            memcpy(&retry_at, stored + sizeof(encoded), sizeof(retry_at));
            assert(memcmp(stored, encoded, sizeof(encoded)) == 0);
            assert(be64toh(retry_at) > static_cast<uint64_t>(time(nullptr)));
            settled = true;
        }
        mdb_txn_abort(txn);
        if (!settled) {
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
        }
    }
    mdb_env_close(env);
    assert(settled);
}

static bool voucher_queue_contains(const std::filesystem::path& directory, uint8_t prefix,
                                   const Key& owner, const HashT& packet_hash) {
    MDB_env* env;
    auto path = directory / "fs/lmdb";
    assert(mdb_env_create(&env) == 0 && mdb_env_open(env, path.c_str(), MDB_RDONLY, 0) == 0);
    MDB_txn* txn;
    MDB_dbi db;
    assert(mdb_txn_begin(env, nullptr, MDB_RDONLY, &txn) == 0);
    assert(mdb_dbi_open(txn, nullptr, 0, &db) == 0);

    uint8_t key[1 + KEY_SIZE + HASH_SIZE]{prefix};
    memcpy(key + 1, owner.b, KEY_SIZE);
    memcpy(key + 1 + KEY_SIZE, packet_hash.b, HASH_SIZE);
    MDB_val id{sizeof(key), key}, value;
    int status = mdb_get(txn, db, &id, &value);
    assert(status == 0 || status == MDB_NOTFOUND);
    mdb_txn_abort(txn);
    mdb_env_close(env);
    return status == 0;
}

static void check_native_delivery(const char* executable, const char* root, const KeyPair& author,
                                  bool shared_node) {
    auto source_dir = std::filesystem::path(root) / (shared_node ? "shared" : "source");
    auto recipient_dir = shared_node ? source_dir : std::filesystem::path(root) / "recipient";
    KeyPair source{}, recipient{}, reader{};
    std::filesystem::create_directories(source_dir);
    std::filesystem::create_directories(recipient_dir);
    assert(load_node_identity(source, (source_dir / "keys").c_str()));
    assert(load_node_identity(recipient, (recipient_dir / "keys").c_str()));
    assert(new_keypair(&reader) == 0);
    assert(fs_enroll_account(source_dir.c_str(), "alice", &author.pub) == FS_ACCOUNT_ENROLLED);
    assert(fs_enroll_account(recipient_dir.c_str(), "bob", &reader.pub) == FS_ACCOUNT_ENROLLED);

    char source_key[2 * KEY_SIZE + 1], recipient_key[2 * KEY_SIZE + 1], reader_key[2 * KEY_SIZE + 1];
    sodium_bin2hex(source_key, sizeof(source_key), source.pub.b, KEY_SIZE);
    sodium_bin2hex(recipient_key, sizeof(recipient_key), recipient.pub.b, KEY_SIZE);
    sodium_bin2hex(reader_key, sizeof(reader_key), reader.pub.b, KEY_SIZE);
    auto bob_config = recipient_dir / "socialz.conf";
    std::ofstream bob(bob_config);
    bob << "data_dir = " << recipient_dir.string() << "\nhttp_port = 0\npeer_port = 0\n"
        << "redemptions_per_batch = 2\ninbox_contact_messages = 1\n";
    if (!shared_node) {
        bob << "peer = " << source_key << '\n';
    }
    bob.close();
    assert(bob);
    uint16_t bob_http, bob_peer;
    pid_t bob_process = launch_node(executable, bob_config, bob_http, &bob_peer);

    auto alice_config = source_dir / "socialz.conf";
    uint16_t alice_http = bob_http;
    pid_t alice_process = 0;
    if (!shared_node) {
        std::ofstream alice(alice_config);
        alice << "data_dir = " << source_dir.string() << "\nhttp_port = 0\npeer_bind = 127.0.0.1\n"
              << "peer = " << recipient_key << " 127.0.0.1 " << bob_peer << "\n"
              << "account_peer = " << reader_key << ' ' << recipient_key << '\n';
        alice.close();
        assert(alice);
        alice_process = launch_node(executable, alice_config, alice_http);
    }

    std::string ciphertext(BUFF_1M + 197, '\0');
    randombytes_buf(ciphertext.data(), ciphertext.size());
    Hasher hasher = new_hasher();
    hash_update(&hasher, reinterpret_cast<const uint8_t*>(ciphertext.data()), ciphertext.size());
    HashT package = hash_finalize(&hasher);
    const HashT source_label{{7}};
    int upload = connect_http(alice_http);
    send_request(upload, put_header(author, source_label, ciphertext));
    send_request(upload, ciphertext);
    auto uploaded = read_response(upload);
    BlobPutStatus put_status;
    assert(uploaded.starts_with("HTTP/1.1 200 ") && parse_blob_put_response(
        &put_status, reinterpret_cast<const uint8_t*>(uploaded.data() + uploaded.size() - BLOB_PUT_RESPONSE_SIZE),
        BLOB_PUT_RESPONSE_SIZE) == 0 && put_status == BLOB_PUT_STORED);

    VoucherSubmission offer{};
    offer.contact.kind = PERMISSION_CONTACT;
    offer.feed.kind = PERMISSION_FEED;
    offer.contact.giver = offer.feed.giver = reader.pub;
    offer.contact.recipient = offer.feed.recipient = author.pub;
    offer.feed.contact_hash = hash_perm(&offer.contact);
    HashT permissions[] = {offer.feed.contact_hash, hash_perm(&offer.feed)};
    assert(sign_hash(&reader.priv, &offer.contact.signature, &permissions[0]) == 0);
    assert(sign_hash(&reader.priv, &offer.feed.signature, &permissions[1]) == 0);
    assert(post_hash_batch(bob_http, reader, REQUEST_NEW_PERMISSIONS, permissions) == HASH_BATCH_APPLIED);
    check_queued_invitation(alice_http, bob_http, author, reader, offer.contact, source_dir);

    offer.voucher.sender = author.pub;
    offer.voucher.recipient = reader.pub;
    offer.voucher.source_peer_key = source.pub;
    offer.voucher.permission_hash = permissions[1];
    offer.voucher.package_hash = package;
    offer.voucher.source_label = source_label;
    offer.voucher.package_size = ciphertext.size();
    offer.voucher.expires_at = time(nullptr) + 60;
    HashT voucher_hash = hash_voucher(&offer.voucher);
    assert(sign_hash(&author.priv, &offer.voucher.signature, &voucher_hash) == 0);

    uint8_t batch[VOUCHER_BATCH_HEADER_SIZE + VOUCHER_SUBMISSION_SIZE + SIGNATURE_SIZE]{};
    Request request{.kind = REQUEST_QUEUE_VOUCHERS,
                    .data = {.voucher_batch = {.owner = author.pub, .count = 1}}};
    assert(marshal_voucher_batch_request(batch, &request) == VOUCHER_BATCH_HEADER_SIZE);
    assert(marshal_voucher_submission(batch + VOUCHER_BATCH_HEADER_SIZE, &offer) == VOUCHER_SUBMISSION_SIZE);
    assert(sign_voucher_batch_request(batch, sizeof(batch), &author.priv) == 0);
    Hasher packet_hasher = new_hasher();
    hash_update(&packet_hasher, batch + VOUCHER_BATCH_HEADER_SIZE, VOUCHER_SUBMISSION_SIZE);
    HashT packet_hash = hash_finalize(&packet_hasher);

    if (!shared_node) {
        // Hold the receiving node until the sender has acknowledged the durable outbox write.
        int status;
        assert(kill(bob_process, SIGSTOP) == 0);
        assert(waitpid(bob_process, &status, WUNTRACED) == bob_process && WIFSTOPPED(status));
    }

    auto queue_offer = [&](uint16_t port) {
        auto queued = post_social_bytes(port, {reinterpret_cast<const char*>(batch), sizeof(batch)});
        VoucherBatchStatus status;
        const auto* bytes = reinterpret_cast<const uint8_t*>(queued.data());
        assert(parse_voucher_batch_response(&status, bytes, queued.size()) == 0 &&
               status == VOUCHER_BATCH_QUEUED);
    };
    auto outbox_pending = [&] {
        return voucher_queue_contains(source_dir, 'O', author.pub, packet_hash);
    };
    auto wait_for_outbox = [&] {
        for (int attempt = 0; attempt < 150 && outbox_pending(); ++attempt) {
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
        }
        assert(!outbox_pending());
    };
    queue_offer(alice_http);

    if (!shared_node) {
        stop_node_process(alice_process);
        assert(outbox_pending());
        alice_process = launch_node(executable, alice_config, alice_http);
        assert(kill(bob_process, SIGCONT) == 0);
    }

    request = {.kind = REQUEST_VOUCHER_INBOX_GET, .data = {.inbox = {.owner = reader.pub}}};
    assert(sign_inbox_request(&request, &reader.priv) == 0);
    uint8_t pull[INBOX_GET_REQUEST_SIZE];
    assert(marshal_inbox_request(pull, &request) == sizeof(pull));
    bool ready = false;
    for (int attempt = 0; attempt < 250 && !ready; ++attempt) {
        auto reply = post_social_bytes(bob_http, {reinterpret_cast<const char*>(pull), sizeof(pull)});
        InboxResponse page;
        const auto* bytes = reinterpret_cast<const uint8_t*>(reply.data());
        assert(reply.size() >= INBOX_GET_RESPONSE_SIZE && parse_inbox_response(
            &page, request.kind, bytes, INBOX_GET_RESPONSE_SIZE) == 0 && page.status == INBOX_RESPONSE_OK);
        assert(reply.size() == INBOX_GET_RESPONSE_SIZE + page.page_size);
        if (page.page_size) {
            assert(page.page_size == INBOX_BLOCK_HEADER_SIZE + VOUCHER_SUBMISSION_SIZE);
            VoucherSubmission delivered;
            assert(parse_voucher_submission(&delivered, bytes + INBOX_GET_RESPONSE_SIZE + INBOX_BLOCK_HEADER_SIZE,
                                             VOUCHER_SUBMISSION_SIZE) == VOUCHER_SUBMISSION_SIZE);
            HashT received_hash = hash_voucher(&delivered.voucher);
            assert(hash_is_equal(&voucher_hash, &received_hash));
            ready = true;
        } else {
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
        }
    }
    assert(ready);
    check_download(bob_http, reader.pub, voucher_hash, ciphertext);
    if (shared_node) {
        check_download(alice_http, author.pub, source_label, ciphertext);
        assert(post_hash_batch(bob_http, reader, REQUEST_VOUCHER_INBOX_ACK, {&voucher_hash, 1}) ==
               HASH_BATCH_APPLIED);
        stop_node_process(bob_process);
        bob_process = launch_node(executable, bob_config, bob_http);

        // The receipt still rejects re-queuing when the same signed offer returns after restart.
        queue_offer(bob_http);
        wait_for_outbox();
        assert(!voucher_queue_contains(recipient_dir, 'I', reader.pub, packet_hash));
        assert(!voucher_queue_contains(recipient_dir, 'R', reader.pub, voucher_hash));
    } else {
        wait_for_outbox();
        stop_node_process(alice_process);
    }
    stop_node_process(bob_process);
}

static void check_executable(const char* executable, const char* data_dir, const KeyPair& owner) {
    char owner_hex[2 * KEY_SIZE + 1];
    sodium_bin2hex(owner_hex, sizeof(owner_hex), owner.pub.b, KEY_SIZE);
    auto config_path = std::filesystem::path(data_dir) / "socialz.conf";
    std::ofstream config(config_path);
    config << "http_port = 0\ndata_dir = " << data_dir
           << "\ndisk_quota_bytes = 4194304\nmax_put_bytes = 1048576\n"
           << "inbox_contact_bytes = 4096\ninbox_account_bytes = 8192\n"
           << "inbox_total_bytes = 16384\ninbox_contact_messages = 8\n";
    config.close();
    assert(config);

    pid_t enrollment = fork();
    assert(enrollment >= 0);
    if (enrollment == 0) {
        execl(executable, executable, "enroll", config_path.c_str(), "alice", owner_hex, nullptr);
        _exit(127);
    }
    int enrollment_status = 0;
    assert(waitpid(enrollment, &enrollment_status, 0) == enrollment);
    assert(WIFEXITED(enrollment_status) && WEXITSTATUS(enrollment_status) == 0);
    KeyPair bob{};
    assert(crypto_sign_keypair(bob.pub.b, bob.priv.b) == 0);
    assert(fs_enroll_account(data_dir, "bob", &bob.pub) == FS_ACCOUNT_ENROLLED);

    uint16_t port;
    pid_t child = launch_node(executable, config_path, port);
    HashT permissions[PERMISSION_BATCH_MAX_COUNT]{};
    randombytes_buf(permissions, sizeof(permissions));
    assert(post_hash_batch(port, owner, REQUEST_NEW_PERMISSIONS, permissions) == HASH_BATCH_APPLIED);
    assert(post_hash_batch(port, bob, REQUEST_NEW_PERMISSIONS, {permissions, 1}) ==
           HASH_BATCH_APPLIED);
    assert(post_hash_batch(port, bob, REQUEST_REVOKE_PERMISSIONS, {permissions, 1}) ==
           HASH_BATCH_APPLIED);
    assert(post_hash_batch(port, owner, REQUEST_REVOKE_PERMISSIONS, {permissions, 2}, true) ==
           HASH_BATCH_REJECTED);
    KeyPair unknown{};
    assert(crypto_sign_keypair(unknown.pub.b, unknown.priv.b) == 0);
    assert(post_hash_batch(port, unknown, REQUEST_NEW_PERMISSIONS, {permissions, 1}) ==
           HASH_BATCH_REJECTED);

    assert(queue_vouchers(port, unknown, 1, 1) == VOUCHER_BATCH_DENIED);
    assert(queue_vouchers(port, owner, 1024, 1, true) == VOUCHER_BATCH_DENIED);
    for (uint32_t first = 1; first < 1024; first += VOUCHER_BATCH_MAX_COUNT) {
        uint32_t count = std::min<uint32_t>(VOUCHER_BATCH_MAX_COUNT, 1024 - first);
        assert(queue_vouchers(port, owner, first, count) == VOUCHER_BATCH_QUEUED);
    }
    // Reject the whole batch when only its first entry would fit.
    assert(queue_vouchers(port, owner, 1024, 2) == VOUCHER_BATCH_OUTBOX_FULL);

    check_upload(port, std::filesystem::path(data_dir) / "fs/f_tree/blobs", owner);
    assert(lookup_account(port, "alice").starts_with("HTTP/1.1 404 "));
    assert(lookup_account(port, "unknown").starts_with("HTTP/1.1 404 "));

    HashT label;
    account_header_label(&label);
    std::string ciphertext(ENCRYPTED_ACCOUNT_HEADER_SIZE, '\0');
    randombytes_buf(ciphertext.data(), ciphertext.size());
    int upload = connect_http(port);
    send_request(upload, put_header(owner, label, ciphertext));
    send_request(upload, ciphertext);
    auto stored = read_response(upload);
    BlobPutStatus status;
    assert(stored.starts_with("HTTP/1.1 200 OK\r\n"));
    assert(parse_blob_put_response(
        &status, reinterpret_cast<const uint8_t*>(stored.data() + stored.size() - BLOB_PUT_RESPONSE_SIZE),
        BLOB_PUT_RESPONSE_SIZE) == 0 && status == BLOB_PUT_STORED);

    auto first_login = lookup_account(port, "alice");
    size_t first_header = first_login.find("\r\n\r\n");
    assert(first_header != std::string::npos);
    AccountResponseMetadata first_metadata;
    assert(parse_account_response_metadata(
        &first_metadata, reinterpret_cast<const uint8_t*>(first_login.data() + first_header + 4),
        ACCOUNT_RESPONSE_METADATA_SIZE
    ) == 0);
    stop_node_process(child);
    assert(permission_registered(data_dir, owner.pub, permissions[0]));
    assert(permission_registered(data_dir, owner.pub, permissions[1]));
    assert(permission_registered(data_dir, owner.pub, permissions[PERMISSION_BATCH_MAX_COUNT - 1]));
    assert(!permission_registered(data_dir, bob.pub, permissions[0]));
    assert(!permission_registered(data_dir, unknown.pub, permissions[0]));

    child = launch_node(executable, config_path, port);
    assert(queue_vouchers(port, owner, 1, VOUCHER_BATCH_MAX_COUNT) == VOUCHER_BATCH_QUEUED);
    assert(queue_vouchers(port, owner, 1025, 1) == VOUCHER_BATCH_QUEUED);
    assert(queue_vouchers(port, owner, 1024, 1) == VOUCHER_BATCH_OUTBOX_FULL);
    assert(queue_vouchers(port, bob, 1, 1) == VOUCHER_BATCH_QUEUED);
    assert(post_hash_batch(port, owner, REQUEST_NEW_PERMISSIONS, {permissions, 1}) ==
           HASH_BATCH_APPLIED);
    for (int attempt = 0; attempt < 2; ++attempt) {
        assert(post_hash_batch(port, owner, REQUEST_REVOKE_PERMISSIONS, permissions) ==
               HASH_BATCH_APPLIED);
    }
    auto response = lookup_account(port, "alice");
    assert(response.starts_with("HTTP/1.1 200 OK\r\n"));
    size_t header_end = response.find("\r\n\r\n");
    assert(header_end != std::string::npos);
    auto body = std::string_view(response).substr(header_end + 4);
    assert(body.size() == ACCOUNT_RESPONSE_SIZE);

    AccountResponseMetadata metadata;
    assert(parse_account_response_metadata(
        &metadata, reinterpret_cast<const uint8_t*>(body.data()), ACCOUNT_RESPONSE_METADATA_SIZE) == 0);
    assert(memcmp(metadata.account.b, owner.pub.b, KEY_SIZE) == 0);
    Key zero{};
    assert(memcmp(metadata.peer_key.b, zero.b, KEY_SIZE) != 0);
    assert(memcmp(metadata.peer_key.b, first_metadata.peer_key.b, KEY_SIZE) == 0);
    assert(metadata.size == ciphertext.size() && body.substr(ACCOUNT_RESPONSE_METADATA_SIZE) == ciphertext);
    Hasher hasher = new_hasher();
    hash_update(&hasher, reinterpret_cast<const uint8_t*>(ciphertext.data()), ciphertext.size());
    HashT hash = hash_finalize(&hasher);
    assert(hash_is_equal(&hash, &metadata.hash));
    stop_node_process(child);
    assert(!permission_registered(data_dir, owner.pub, permissions[0]));
    assert(!permission_registered(data_dir, owner.pub, permissions[PERMISSION_BATCH_MAX_COUNT - 1]));
}

int main(int argc, char** argv) {
    char data_dir[] = "/tmp/sz-http-actor-XXXXXX";
    assert(mkdtemp(data_dir) && sodium_init() >= 0);
    KeyPair owner{};
    assert(crypto_sign_keypair(owner.pub.b, owner.priv.b) == 0);
#ifdef SZ_TEST_CLIENT
    if (argc == 3) {
        std::string_view mode = argv[1];
        NodeClientTest test = TEST_NODE_LOGIN;
        if (mode == "--client-package") {
            test = TEST_NODE_PACKAGE;
        } else if (mode == "--client-delete") {
            test = TEST_NODE_DELETE;
        } else if (mode == "--client-publish") {
            test = TEST_NODE_PUBLISH;
        } else {
            assert(mode == "--client-login");
        }
        check_client_process(argv[2], data_dir, owner, test);
        std::filesystem::remove_all(data_dir);
        return 0;
    }
#endif
    if (argc == 2) {
        check_executable(argv[1], data_dir, owner);
        check_native_delivery(argv[1], data_dir, owner, false);
        check_native_delivery(argv[1], data_dir, owner, true);
        check_https(argv[1], data_dir, owner);
        std::filesystem::remove_all(data_dir);
        return 0;
    }

    assert(fs_enroll_account(data_dir, "alice", &owner.pub) == FS_ACCOUNT_ENROLLED);
    KeyPair other{};
    assert(crypto_sign_keypair(other.pub.b, other.priv.b) == 0);
    assert(fs_enroll_account(data_dir, "bob", &other.pub) == FS_ACCOUNT_ENROLLED);
    auto ready = seed_ready_vouchers(data_dir, owner.pub);
    seed_inbox(data_dir, owner.pub, other.pub);
    auto store = std::filesystem::path(data_dir) / "fs/f_tree/blobs";
    HashT large_label{{9}};
    constexpr uint64_t large_size = 5ULL * 1024 * 1024 * 1024;
    seed_large_blob(store, owner.pub, large_label, large_size);
    SZT* node = new_sz();
    assert(node);
    ActorConfig config = default_actor_config(ACTOR_RPC, 8);
    config.out_q_sizes.work = config.in_q_sizes.work = config.in_q_sizes.control = 1;
    Actor* rpc = new_actor(node, &config);
    assert(rpc);
    check_socket_event_tag(rpc);
    HttpConfig public_plaintext{.max_connections = 2, .bind_ip = "0.0.0.0"};
    assert(!start_http(rpc, &public_plaintext, nullptr));

    config.id = ACTOR_FS;
    config.out_q_sizes.control = 1;
    Actor* fs = new_actor(node, &config);
    assert(fs);
    FSConfig storage{
        .msgs_cap = 4, .map_size = 4 * 1024 * 1024,
        .concurrent_sessions = 2, .allotted_space = large_size + 3 * BUFF_1M,
        .data_dir = data_dir,
    };
    ActorThread* fs_thread = start_fs(fs, &storage);
    assert(fs_thread);
    auto site = std::filesystem::path(data_dir) / "site";
    std::filesystem::create_directories(site);
    std::string asset(64 * 1024, 'x');
    asset.append(64 * 1024 + 31, 'y');
    std::ofstream(site / "index.html") << asset;
    HttpConfig http{.max_connections = 2, .static_dir = site.c_str()};
    uint16_t port = 0;
    ActorThread* thread = start_http(rpc, &http, &port);
    assert(thread && port);
    std::thread router([node] { assert(run(node) == 0); });

    int page = connect_http(port);
    send_request(page, "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n");
    auto served = read_response(page);
    assert(served.starts_with("HTTP/1.1 200 ") && served.ends_with(asset));

    constexpr std::string_view probe = "POST /health HTTP/1.1\r\nHost: localhost\r\n\r\n";
    int slow = connect_http(port);
    send_request(slow, "POST /he");

    int fast = connect_http(port);
    send_request(fast, probe);
    assert(read_response(fast).ends_with("\r\n\r\nok\n"));

    send_request(slow, "alth HTTP/1.1\r\nHost: localhost\r\nContent-Length: 4\r\n\r\nab");
    int abandoned = connect_http(port);
    send_request(abandoned, "POST /he");
    int refused = connect_http(port);
    assert(read_response(refused).empty());

    // Reading EOF confirms that the server has closed the incomplete request.
    assert(shutdown(abandoned, SHUT_WR) == 0);
    assert(read_response(abandoned).empty());
    fast = connect_http(port);
    send_request(fast, probe);
    assert(read_response(fast).starts_with("HTTP/1.1 200 OK\r\n"));

    send_request(slow, "cd");
    assert(shutdown(slow, SHUT_WR) == 0);
    assert(read_response(slow).starts_with("HTTP/1.1 200 OK\r\n"));

    int oversized = connect_http(port);
    send_request(oversized, "POST /health HTTP/1.1\r\nHost: localhost\r\n"
                            "Content-Length: 65536\r\n\r\n");
    assert(read_response(oversized).starts_with("HTTP/1.1 413 "));

    int chunked = connect_http(port);
    send_request(chunked, "POST /health HTTP/1.1\r\nHost: localhost\r\n"
                          "Transfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n");
    assert(read_response(chunked).starts_with("HTTP/1.1 200 OK\r\n"));

    int unknown = connect_http(port);
    send_request(unknown, "POST /unknown HTTP/1.1\r\nHost: localhost\r\n\r\n");
    assert(read_response(unknown).starts_with("HTTP/1.1 404 "));

    check_upload(port, store, owner, rpc);
    check_ready_vouchers(port, owner, other, ready);
    check_inbox(port, owner, other);

    int slow_get = request_blob(port, owner.pub, large_label, 4096);
    std::string start;
    size_t body = std::string::npos;
    while (body == std::string::npos || start.size() < body + 4 + BLOB_GET_HEADER_SIZE) {
        char bytes[128];
        ssize_t n = recv(slow_get, bytes, sizeof(bytes), 0);
        assert(n > 0);
        start.append(bytes, n);
        body = start.find("\r\n\r\n");
    }
    assert(start.starts_with("HTTP/1.1 200 OK\r\n"));
    std::string length = "\r\nContent-Length: " +
                         std::to_string(large_size + BLOB_GET_HEADER_SIZE);
    assert(std::string_view(start).substr(0, body).ends_with(length));
    uint64_t size;
    HashT hash;
    assert(parse_blob_get_header(&hash, &size, reinterpret_cast<const uint8_t*>(start.data() + body + 4),
                                 BLOB_GET_HEADER_SIZE) == 0);
    assert(size == large_size);
    fast = connect_http(port);
    send_request(fast, probe);
    assert(read_response(fast).starts_with("HTTP/1.1 200 OK\r\n"));
    linger reset{.l_onoff = 1, .l_linger = 0};
    assert(setsockopt(slow_get, SOL_SOCKET, SO_LINGER, &reset, sizeof(reset)) == 0);
    close(slow_get);

    stop(node);
    router.join();
    wait_on_actor_thread(thread);
    wait_on_actor_thread(fs_thread);
    delete thread;
    delete fs_thread;
    delete_sz(node);
    std::filesystem::remove_all(data_dir);
}
