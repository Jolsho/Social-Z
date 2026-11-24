/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "blob_store.h"
#include "accounts.h"
#include "outbox.h"
#include "vouchers.h"
#include "sz_common/crypto.h"
#include "sz_node/utils/db.h"
#include <sodium/utils.h>
#include <algorithm>
#include <cerrno>
#include <ctime>
#include <filesystem>
#include <fcntl.h>
#include <limits>
#include <sys/stat.h>
#include <unistd.h>
#include <utility>

static constexpr auto BLOB_IDLE_TIMEOUT = std::chrono::seconds(60);

BlobSession::~BlobSession() {
    free_vec(read_ahead);
    if (fd >= 0) {
        close(fd);
    }
    if (!staging_path.empty()) {
        unlink(staging_path.c_str());
    }
}

BlobStore::~BlobStore() {
    if (dir_fd >= 0) {
        close(dir_fd);
    }
}

bool open_blob_store(BlobStore& store, const std::string& root,
                     size_t session_limit, uint64_t byte_limit, uint64_t max_put_bytes) {
    store.root = root;
    store.session_limit = session_limit;
    store.byte_limit = byte_limit;
    if (max_put_bytes) {
        store.max_put_bytes = max_put_bytes;
    }

    std::filesystem::create_directories(root);
    for (const auto& entry : std::filesystem::directory_iterator(root)) {
        if (!std::filesystem::is_regular_file(entry.symlink_status())) {
            continue;
        }
        auto name = entry.path().filename().string();
        if (name.size() == 14 && name.starts_with(".upload-")) {
            // Staging files left by a stopped node were never published.
            std::filesystem::remove(entry.path());
        } else if (name.size() == 2 * HASH_SIZE &&
                   name.find_first_not_of("0123456789abcdef") == std::string::npos) {
            auto size = entry.file_size();
            if (size > UINT64_MAX - store.stored_bytes) {
                return false;
            }
            store.stored_bytes += size;
        }
    }
    store.dir_fd = open(root.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    return store.dir_fd >= 0;
}

static bool read_all(int fd, uint8_t* bytes, size_t size) {
    while (size) {
        ssize_t count = read(fd, bytes, size);
        if (count < 0 && errno == EINTR) {
            continue;
        }
        if (count <= 0) {
            return false;
        }
        bytes += count;
        size -= count;
    }
    return true;
}

static bool write_all(int fd, const uint8_t* bytes, size_t size) {
    while (size) {
        ssize_t count = write(fd, bytes, size);
        if (count < 0 && errno == EINTR) {
            continue;
        }
        if (count <= 0) {
            return false;
        }
        bytes += count;
        size -= count;
    }
    return true;
}

// 1 is a stored regular file, 0 is absent, and -1 is a storage error.
static int stat_blob(int dir, const char* name, struct stat& file) {
    if (fstatat(dir, name, &file, AT_SYMLINK_NOFOLLOW) != 0) {
        return errno == ENOENT ? 0 : -1;
    }
    return S_ISREG(file.st_mode) ? 1 : -1;
}

static BlobReply blob_put_reply(BufferStore* buffers, BlobPutStatus status) {
    Vec* body = grab_buff(buffers, BLOB_PUT_RESPONSE_SIZE);
    if (!body) {
        return {FS_BLOB_FAILED};
    }
    vec_grow_by(body, marshal_blob_put_response(body->b, status));
    return {FS_BLOB_REPLY, body};
}

static bool has_blob_reader(const BlobStore& store, const struct stat& file,
                            const BlobSession* except = nullptr) {
    for (const auto& [id, session] : store.sessions) {
        if (&session != except && session.kind == REQUEST_BLOB_GET &&
            session.device == file.st_dev && session.inode == file.st_ino) {
            return true;
        }
    }
    return false;
}

static void close_blob(BlobStore& store, BufferStore* buffers, BlobSessionID id) {
    auto it = store.sessions.find(id);
    if (it == store.sessions.end()) {
        return;
    }
    BlobSession& session = it->second;
    if (session.kind == REQUEST_BLOB_PUT) {
        store.reserved_bytes -= HASH_SIZE + session.size;
    } else {
        // A replacement leaves the old file readable through existing descriptors.
        struct stat file;
        if (fstat(session.fd, &file) == 0 && !file.st_nlink &&
            !has_blob_reader(store, file, &session)) {
            store.stored_bytes -= file.st_size;
        }
    }
    put_buff(buffers, std::exchange(session.read_ahead, nullptr));
    store.sessions.erase(it);
}

static bool read_blob_chunk(BlobSession& session, Vec* body, size_t prefix = 0) {
    if (!body) {
        return false;
    }
    const size_t size = std::min<uint64_t>(body->cap - prefix, session.size - session.transferred);
    if (!read_all(session.fd, body->b + prefix, size)) {
        return false;
    }
    if (prefix) {
        marshal_blob_get_header(body->b, &session.hash, session.size);
    }
    body->len = prefix + size;
    body->c = body->b;
    session.transferred += size;
    return true;
}

static BlobReply start_blob_read(BlobStore& store, BufferStore* buffers,
                                 BlobSessionID id, BlobSession& session) {
    const size_t prefix = session.voucher_hash ? 0 : BLOB_GET_HEADER_SIZE;
    const size_t capacity = std::min<uint64_t>(prefix + session.size, BUFF_1M);
    Vec* body = grab_buff(buffers, capacity);
    if (!read_blob_chunk(session, body, prefix)) {
        put_buff(buffers, body);
        close_blob(store, buffers, id);
        return {FS_BLOB_FAILED};
    }
    session.deadline = std::chrono::steady_clock::now() + BLOB_IDLE_TIMEOUT;
    return {session.transferred == session.size ? FS_BLOB_REPLY : FS_BLOB_MORE, body};
}

void prefetch_blob_reads(BlobStore& store, BufferStore* buffers) {
    for (auto& [id, session] : store.sessions) {
        if (session.kind != REQUEST_BLOB_GET || session.transferred == session.size ||
            session.read_failed || session.voucher_canceled ||
            (session.read_ahead && session.read_ahead->len)) {
            continue;
        }

        // A returned chunk is the spare. Only the first prefetch needs a second buffer.
        if (!session.read_ahead) {
            session.read_ahead = grab_buff(buffers, BUFF_1M);
        }
        session.read_failed = !read_blob_chunk(session, session.read_ahead);
    }
}

static std::optional<BlobReply> advance_blob_read(
    BlobStore& store, BufferStore* buffers, BlobSessionID id, BlobSession& session, Vec* returned) {
    if (session.voucher_canceled || !returned || session.read_failed) {
        auto code = session.voucher_canceled ? FS_VOUCHER_REDEEM_MISSING : FS_BLOB_FAILED;
        put_buff(buffers, returned);
        close_blob(store, buffers, id);
        return BlobReply{code};
    }

    Vec* next = std::exchange(session.read_ahead, nullptr);
    bool done = session.transferred == session.size;
    if (!next) {
        put_buff(buffers, returned);
        close_blob(store, buffers, id);
        if (done) {
            // The network actor has finished sending the final chunk.
            return std::nullopt;
        }
        return BlobReply{FS_BLOB_FAILED};
    }

    if (done) {
        put_buff(buffers, returned);
    } else {
        returned->len = 0;
        session.read_ahead = returned;
    }

    session.deadline = std::chrono::steady_clock::now() + BLOB_IDLE_TIMEOUT;
    return BlobReply{done ? FS_BLOB_REPLY : FS_BLOB_MORE, next};
}

// 1 opens a reader, 0 means the file is absent, and -1 means storage failed.
static int open_blob_reader(BlobStore& store, BlobSessionID id, const char* locator) {
    if (store.sessions.size() >= store.session_limit) {
        return -1;
    }

    BlobSession& session = store.sessions.try_emplace(id).first->second;
    session.kind = REQUEST_BLOB_GET;
    session.fd = openat(store.dir_fd, locator, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (session.fd < 0) {
        int error = errno;
        store.sessions.erase(id);
        return error == ENOENT ? 0 : -1;
    }

    struct stat file;
    if (fstat(session.fd, &file) != 0 || !S_ISREG(file.st_mode) ||
        file.st_size <= HASH_SIZE || !read_all(session.fd, session.hash.b, HASH_SIZE)) {
        store.sessions.erase(id);
        return -1;
    }
    session.size = file.st_size - HASH_SIZE;
    session.device = file.st_dev;
    session.inode = file.st_ino;
    return 1;
}

static bool stage_blob_put(BlobStore& store, BufferStore* buffers, BlobSessionID id,
                           const BlobRequest& blob, const std::array<char, 2 * HASH_SIZE + 1>& locator) {
    uint64_t size = blob.ciphertext_size;
    // The stored file includes its hash prefix. Keep the total representable by off_t.
    if (size > store.max_put_bytes ||
        size > static_cast<uint64_t>(std::numeric_limits<off_t>::max()) - HASH_SIZE ||
        store.sessions.size() >= store.session_limit ||
        store.stored_bytes > store.byte_limit ||
        store.reserved_bytes > store.byte_limit - store.stored_bytes ||
        HASH_SIZE + size > store.byte_limit - store.stored_bytes - store.reserved_bytes) {
        return false;
    }

    std::string stage = store.root + "/.upload-XXXXXX";
    BlobSession& session = store.sessions.try_emplace(id).first->second;
    session.kind = REQUEST_BLOB_PUT;
    session.size = size;
    session.locator = locator;
    session.hash = blob.ciphertext_hash;
    session.hasher = new_hasher();
    session.deadline = std::chrono::steady_clock::now() + BLOB_IDLE_TIMEOUT;
    store.reserved_bytes += HASH_SIZE + size;

    session.fd = mkostemp(stage.data(), O_CLOEXEC);
    if (session.fd >= 0) {
        session.staging_path = std::move(stage);
        if (write_all(session.fd, session.hash.b, HASH_SIZE)) {
            return true;
        }
    }
    close_blob(store, buffers, id);
    return false;
}

static std::optional<BlobReply> begin_blob(
    BlobStore& store, const LocalAccounts& locals, LMDB* db,
    BufferStore* buffers, const Msg& msg, BlobSessionID id) {
    Request request{};
    if (!msg.data || !msg.data->b || msg.data->len > msg.data->cap ||
        !msg.id || store.sessions.contains(id) ||
        parse_request(&request, msg.data->b, msg.data->len) != 0 ||
        (request.kind != REQUEST_BLOB_PUT && request.kind != REQUEST_BLOB_GET &&
         request.kind != REQUEST_BLOB_DELETE && request.kind != REQUEST_ACCOUNT)) {
        return BlobReply{FS_BLOB_FAILED};
    }

    bool account = request.kind == REQUEST_ACCOUNT;
    BlobRequest blob{};
    if (account) {
        auto owner = locals.by_username.find(request.data.username);
        if (owner == locals.by_username.end()) {
            return BlobReply{FS_ACCOUNT_MISSING};
        }
        blob.owner = owner->second;
        account_header_label(&blob.label);
    } else {
        blob = request.data.blob;
    }

    if (!locals.by_key.contains(blob.owner) ||
        (!account && request.kind != REQUEST_BLOB_GET && !verify_blob_request_signature(&request))) {
        if (request.kind == REQUEST_BLOB_PUT) {
            return blob_put_reply(buffers, BLOB_PUT_REJECTED);
        }
        return BlobReply{request.kind == REQUEST_BLOB_DELETE ? FS_BLOB_DENIED : FS_BLOB_FAILED};
    }
    HashT hash;
    blob_locator(&hash, &blob.label, &blob.owner);
    std::array<char, 2 * HASH_SIZE + 1> locator;
    sodium_bin2hex(locator.data(), locator.size(), hash.b, HASH_SIZE);

    if (request.kind == REQUEST_BLOB_DELETE) {
        struct stat file;
        int found = stat_blob(store.dir_fd, locator.data(), file);
        if (found < 0 || cancel_outbox_vouchers(db, blob.owner, store.peer_key, blob.label) != 0 ||
            (found && unlinkat(store.dir_fd, locator.data(), 0) != 0)) {
            return BlobReply{FS_BLOB_FAILED};
        }
        if (found && !has_blob_reader(store, file)) {
            store.stored_bytes -= file.st_size;
        }
        for (auto& [active_id, session] : store.sessions) {
            if (session.voucher_hash && session.locator == locator) {
                session.voucher_canceled = true;
            }
        }
        return BlobReply{!found || fsync(store.dir_fd) == 0 ? FS_BLOB_REPLY : FS_BLOB_FAILED};
    }

    if (request.kind == REQUEST_BLOB_PUT) {
        if (stage_blob_put(store, buffers, id, blob, locator)) {
            return std::nullopt;
        }
        return blob_put_reply(buffers, BLOB_PUT_REJECTED);
    }

    int opened = open_blob_reader(store, id, locator.data());
    if (opened < 0) {
        return BlobReply{FS_BLOB_FAILED};
    }
    if (!opened) {
        if (account) {
            return BlobReply{FS_ACCOUNT_MISSING};
        }
        Vec* body = grab_buff(buffers, BLOB_GET_RESPONSE_SIZE);
        if (body) {
            vec_grow_by(body, marshal_blob_get_response(body->b, BLOB_GET_NOT_FOUND));
        }
        return BlobReply{body ? FS_BLOB_REPLY : FS_BLOB_FAILED, body};
    }

    BlobSession& session = store.sessions.at(id);
    if (account) {
        if (session.size != ENCRYPTED_ACCOUNT_HEADER_SIZE) {
            close_blob(store, buffers, id);
            return BlobReply{FS_BLOB_FAILED};
        }

        Vec* body = grab_buff(buffers, ACCOUNT_RESPONSE_SIZE);
        if (!body || !read_all(session.fd, body->b + ACCOUNT_RESPONSE_METADATA_SIZE, session.size)) {
            put_buff(buffers, body);
            close_blob(store, buffers, id);
            return BlobReply{FS_BLOB_FAILED};
        }

        AccountResponseMetadata metadata{
            .account = blob.owner, .hash = session.hash, .peer_key = store.peer_key,
            .size = ENCRYPTED_ACCOUNT_HEADER_SIZE,
        };
        marshal_account_response_metadata(body->b, &metadata);
        vec_grow_by(body, ACCOUNT_RESPONSE_SIZE);
        close_blob(store, buffers, id);
        return BlobReply{FS_BLOB_REPLY, body};
    }
    return start_blob_read(store, buffers, id, session);
}

static BlobReply begin_voucher_read(
    BlobStore& store, const LocalAccounts& locals,
    BufferStore* buffers, const Msg& msg, BlobSessionID id) {
    const Vec* input = msg.data;
    Voucher voucher;
    if (!msg.id || !input || input->len != VOUCHER_SIZE || input->len > input->cap ||
        unmarshal_voucher(input->b, input->len, &voucher) != VOUCHER_SIZE) {
        return {FS_BLOB_FAILED};
    }

    time_t now = time(nullptr);
    if (now < 0) {
        return {FS_BLOB_FAILED};
    }
    if (key_is_zero(&store.peer_key) || voucher.source_peer_key != store.peer_key ||
        voucher.expires_at <= static_cast<uint64_t>(now) || !voucher.package_size ||
        !locals.by_key.contains(voucher.sender)) {
        return {FS_BLOB_DENIED};
    }
    HashT digest = hash_voucher(&voucher);
    if (!valid_signature(&voucher.sender, &voucher.signature, &digest)) {
        return {FS_BLOB_DENIED};
    }

    // The shared session cap bounds this scan. Closing the reader drops its voucher hash.
    for (const auto& [active_id, session] : store.sessions) {
        if (session.voucher_hash && hash_is_equal(&*session.voucher_hash, &digest)) {
            return {FS_VOUCHER_REDEEM_BUSY};
        }
    }
    if (store.sessions.contains(id)) {
        return {FS_BLOB_FAILED};
    }

    HashT hash;
    blob_locator(&hash, &voucher.source_label, &voucher.sender);
    std::array<char, 2 * HASH_SIZE + 1> locator;
    sodium_bin2hex(locator.data(), locator.size(), hash.b, HASH_SIZE);
    int opened = open_blob_reader(store, id, locator.data());
    if (opened <= 0) {
        return {opened == 0 ? FS_VOUCHER_REDEEM_MISSING : FS_BLOB_FAILED};
    }

    // PUT already validated the ciphertext. Match its stored hash and size to the voucher.
    BlobSession& session = store.sessions.at(id);
    if (session.size != voucher.package_size || !hash_is_equal(&session.hash, &voucher.package_hash)) {
        close_blob(store, buffers, id);
        return {FS_BLOB_DENIED};
    }
    session.voucher_hash = digest;
    session.locator = locator;
    return start_blob_read(store, buffers, id, session);
}

static bool voucher_expired(uint64_t expires_at) {
    time_t now = time(nullptr);
    return now < 0 || expires_at <= static_cast<uint64_t>(now);
}

// Return 1 for a verified copy, 0 for a mismatch, and -1 for an I/O failure.
static int verify_voucher_file(int fd, BufferStore* buffers, const Voucher& voucher) {
    struct stat file;
    if (fstat(fd, &file) != 0) {
        return -1;
    }
    if (!S_ISREG(file.st_mode) || file.st_size <= HASH_SIZE ||
        static_cast<uint64_t>(file.st_size - HASH_SIZE) != voucher.package_size) {
        return 0;
    }
    HashT recorded;
    if (!read_all(fd, recorded.b, HASH_SIZE)) {
        return -1;
    }
    if (!hash_is_equal(&recorded, &voucher.package_hash)) {
        return 0;
    }

    // The file may be left over from a completed PUT whose ready update never committed.
    Vec* chunk = grab_buff(buffers, std::min<uint64_t>(voucher.package_size, BUFF_1M));
    if (!chunk) {
        return -1;
    }
    Hasher hasher = new_hasher();
    uint64_t remaining = voucher.package_size;
    while (remaining) {
        size_t size = std::min<uint64_t>(remaining, chunk->cap);
        if (!read_all(fd, chunk->b, size)) {
            put_buff(buffers, chunk);
            return -1;
        }
        hash_update(&hasher, chunk->b, size);
        remaining -= size;
    }
    put_buff(buffers, chunk);

    HashT hash = hash_finalize(&hasher);
    if (!hash_is_equal(&hash, &voucher.package_hash)) {
        return 0;
    }
    return fsync(fd) == 0 ? 1 : -1;
}

static BlobReply begin_voucher_put(BlobStore& store, const LocalAccounts& locals, LMDB* db,
                                   BufferStore* buffers, const Msg& msg, BlobSessionID id) {
    if (!msg.id || !msg.data || !msg.data->b || msg.data->len != sizeof(FSVoucherID) ||
        msg.data->len > msg.data->cap || store.sessions.contains(id)) {
        return {FS_BLOB_FAILED};
    }
    FSVoucherID delivery;
    memcpy(&delivery, msg.data->b, sizeof(delivery));
    Voucher voucher;
    int status = load_admitted_voucher(db, delivery, voucher);
    if (status != 0) {
        return {status == MDB_NOTFOUND ? FS_BLOB_DENIED : FS_BLOB_FAILED};
    }
    if (!locals.by_key.contains(delivery.recipient) || voucher_expired(voucher.expires_at)) {
        return {FS_BLOB_DENIED};
    }

    HashT label = hash_voucher(&voucher);
    HashT hash;
    blob_locator(&hash, &label, &delivery.recipient);
    std::array<char, 2 * HASH_SIZE + 1> locator;
    sodium_bin2hex(locator.data(), locator.size(), hash.b, HASH_SIZE);

    int fd = openat(store.dir_fd, locator.data(), O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd >= 0) {
        int verified = verify_voucher_file(fd, buffers, voucher);
        close(fd);
        if (verified < 0) {
            return {FS_BLOB_FAILED};
        }
        if (verified) {
            if (fsync(store.dir_fd) != 0) {
                return {FS_BLOB_FAILED};
            }
            if (voucher_expired(voucher.expires_at)) {
                return {FS_BLOB_DENIED};
            }
            return {mark_voucher_ready(db, delivery, voucher) == 0 ? FS_VOUCHER_STORED : FS_BLOB_FAILED};
        }
    } else if (errno != ENOENT) {
        return {FS_BLOB_FAILED};
    }

    BlobRequest blob{.ciphertext_hash = voucher.package_hash, .ciphertext_size = voucher.package_size};
    Vec* reply = grab_buff(buffers, VOUCHER_SIZE);
    if (!reply || !stage_blob_put(store, buffers, id, blob, locator)) {
        put_buff(buffers, reply);
        return {FS_BLOB_FAILED};
    }
    store.sessions.at(id).voucher_write = delivery;
    vec_grow_by(reply, marshal_voucher(reply->b, &voucher));
    return {FS_VOUCHER_STAGED, reply};
}

static bool append_blob_bytes(BlobSession& session, const Vec* data) {
    if (!data || !data->b || !data->len || data->len > data->cap ||
        data->len > session.size - session.transferred ||
        !write_all(session.fd, data->b, data->len)) {
        return false;
    }
    hash_update(&session.hasher, data->b, data->len);
    session.transferred += data->len;
    session.deadline = std::chrono::steady_clock::now() + BLOB_IDLE_TIMEOUT;
    return true;
}

static BlobReply finish_blob_put(BlobStore& store, BufferStore* buffers, BlobSessionID id,
                                 BlobSession& session, uint64_t expires_at = 0) {
    bool voucher = session.voucher_write.has_value();
    HashT hash = hash_finalize(&session.hasher);
    struct stat previous;
    int found = stat_blob(store.dir_fd, session.locator.data(), previous);
    if (session.transferred != session.size || !hash_is_equal(&hash, &session.hash) ||
        found < 0 || fsync(session.fd) != 0 || (voucher && voucher_expired(expires_at)) ||
        renameat(AT_FDCWD, session.staging_path.c_str(), store.dir_fd, session.locator.data()) != 0) {
        close_blob(store, buffers, id);
        return voucher ? BlobReply{FS_BLOB_FAILED} : blob_put_reply(buffers, BLOB_PUT_REJECTED);
    }

    session.staging_path.clear();
    store.stored_bytes += HASH_SIZE + session.size;
    if (found && !has_blob_reader(store, previous)) {
        store.stored_bytes -= previous.st_size;
    }
    close_blob(store, buffers, id);
    // Rename already published the file. A failed directory sync cannot promise rejection.
    if (fsync(store.dir_fd) == 0) {
        return voucher ? BlobReply{FS_VOUCHER_STORED} : blob_put_reply(buffers, BLOB_PUT_STORED);
    }
    return {FS_BLOB_FAILED};
}

std::optional<BlobReply> handle_blob_message(
    BlobStore& store, const LocalAccounts& locals, LMDB* db,
    BufferStore* buffers, Msg& msg) {
    BlobSessionID id = (static_cast<BlobSessionID>(msg.from) << 16) | msg.id;
    if (msg.code == FS_BLOB_REQUEST) {
        return begin_blob(store, locals, db, buffers, msg, id);
    }
    if (msg.code == FS_VOUCHER_REDEEM) {
        return begin_voucher_read(store, locals, buffers, msg, id);
    }
    if (msg.code == FS_VOUCHER_STAGE) {
        return begin_voucher_put(store, locals, db, buffers, msg, id);
    }
    auto it = store.sessions.find(id);
    if (msg.code == FS_BLOB_ABORT) {
        put_buff(buffers, std::exchange(msg.data, nullptr));
        close_blob(store, buffers, id);
        return std::nullopt;
    }
    if (msg.code == FS_BLOB_NEXT) {
        Vec* returned = std::exchange(msg.data, nullptr);
        if (it != store.sessions.end() && it->second.kind == REQUEST_BLOB_GET) {
            return advance_blob_read(store, buffers, id, it->second, returned);
        }
        put_buff(buffers, returned);
        return BlobReply{FS_BLOB_FAILED};
    }
    if (it == store.sessions.end()) {
        return BlobReply{FS_BLOB_FAILED};
    }
    BlobSession& session = it->second;
    if (session.voucher_canceled) {
        close_blob(store, buffers, id);
        return BlobReply{FS_BLOB_DENIED};
    }

    if (msg.code == FS_BLOB_END && session.kind == REQUEST_BLOB_PUT) {
        if (session.voucher_write) {
            // A permission may have been revoked while the package was in flight.
            FSVoucherID delivery = *session.voucher_write;
            Voucher voucher;
            int status = load_admitted_voucher(db, delivery, voucher);
            if (status != 0 || !append_blob_bytes(session, msg.data)) {
                close_blob(store, buffers, id);
                return BlobReply{status == MDB_NOTFOUND ? FS_BLOB_DENIED : FS_BLOB_FAILED};
            }
            BlobReply reply = finish_blob_put(store, buffers, id, session, voucher.expires_at);
            if (reply.code == FS_VOUCHER_STORED && mark_voucher_ready(db, delivery, voucher) != 0) {
                return BlobReply{FS_BLOB_FAILED};
            }
            return reply;
        }
        return finish_blob_put(store, buffers, id, session);
    }
    if (msg.code == FS_BLOB_DATA && session.kind == REQUEST_BLOB_PUT) {
        if (!append_blob_bytes(session, msg.data)) {
            bool voucher = session.voucher_write.has_value();
            close_blob(store, buffers, id);
            return voucher ? BlobReply{FS_BLOB_FAILED} : blob_put_reply(buffers, BLOB_PUT_REJECTED);
        }
        return std::nullopt;
    }

    close_blob(store, buffers, id);
    return BlobReply{FS_BLOB_FAILED};
}

void mark_revoked_voucher_writes(BlobStore& store, LMDB* db, const Key& owner) {
    for (auto& [id, session] : store.sessions) {
        if (!session.voucher_write || session.voucher_canceled ||
            session.voucher_write->recipient != owner) {
            continue;
        }

        Voucher voucher;
        session.voucher_canceled = load_admitted_voucher(db, *session.voucher_write, voucher) == MDB_NOTFOUND;
    }
}

void expire_blobs(BlobStore& store, BufferStore* buffers, MsgBuffer* outgoing) {
    auto now = std::chrono::steady_clock::now();
    for (auto it = store.sessions.begin(); it != store.sessions.end();) {
        const auto& [id, session] = *it++;
        if (session.voucher_canceled) {
            if (!msg_has_room(outgoing, PRIORITY_WORK)) {
                continue;
            }
            bool reading = session.voucher_hash.has_value();
            Vec* notice = grab_buff(buffers, reading ? HASH_SIZE : sizeof(FSVoucherID));
            if (!notice) {
                continue;
            }

            // Carry the delivery identity because the actor slot can have been reused.
            if (reading) {
                vec_write(notice, session.voucher_hash->b, HASH_SIZE);
            } else {
                vec_write(notice, &*session.voucher_write, sizeof(FSVoucherID));
            }
            *consume_msg(outgoing) = Msg{
                .too = ACTOR_P2P, .from = ACTOR_FS, .reliable = true,
                .id = static_cast<ConnID>(id),
                .code = reading ? FS_VOUCHER_SOURCE_DELETED : FS_VOUCHER_REVOKED,
                .priority = PRIORITY_WORK, .data = notice,
            };
            close_blob(store, buffers, id);
            continue;
        }

        // P2P owns cancellation. Keep the voucher busy until the final return or abort.
        if (!session.voucher_hash && session.deadline <= now) {
            close_blob(store, buffers, id);
        }
    }
}
