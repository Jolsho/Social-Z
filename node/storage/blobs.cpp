/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "blob_store.h"
#include "accounts.h"
#include <sodium/utils.h>
#include <algorithm>
#include <cerrno>
#include <filesystem>
#include <fcntl.h>
#include <limits>
#include <sys/stat.h>
#include <unistd.h>
#include <utility>

static constexpr auto BLOB_IDLE_TIMEOUT = std::chrono::seconds(60);

BlobSession::~BlobSession() {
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

static void close_blob(BlobStore& store, ConnID id) {
    auto it = store.sessions.find(id);
    if (it == store.sessions.end()) {
        return;
    }
    const BlobSession& session = it->second;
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
    store.sessions.erase(it);
}

static BlobReply send_blob_chunk(BlobStore& store, BufferStore* buffers,
                                 ConnID id, BlobSession& session) {
    const bool first = session.transferred == 0;
    const size_t prefix = first ? BLOB_GET_HEADER_SIZE : 0;
    const size_t size = std::min<uint64_t>(BUFF_XL - prefix, session.size - session.transferred);
    Vec* body = grab_buff(buffers, static_cast<uint16_t>(prefix + size));
    if (!body || !read_all(session.fd, body->b + prefix, size)) {
        put_buff(buffers, body);
        close_blob(store, id);
        return BlobReply{FS_BLOB_FAILED};
    }
    if (first) {
        marshal_blob_get_header(body->b, &session.hash, session.size);
    }
    vec_grow_by(body, prefix + size);
    session.transferred += size;
    bool done = session.transferred == session.size;
    if (done) {
        close_blob(store, id);
    } else {
        session.deadline = std::chrono::steady_clock::now() + BLOB_IDLE_TIMEOUT;
    }
    return {done ? FS_BLOB_REPLY : FS_BLOB_MORE, body};
}

static std::optional<BlobReply> begin_blob(
    BlobStore& store, const LocalAccounts& locals,
    BufferStore* buffers, const Msg& msg) {
    Request request{};
    if (!msg.data || !msg.data->b || msg.data->len > msg.data->cap ||
        !msg.id || store.sessions.contains(msg.id) ||
        parse_request(&request, msg.data->b, msg.data->len) != 0 ||
        (msg.code == FS_BLOB_OPEN && (!msg.reliable || request.kind != REQUEST_BLOB_GET)) ||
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
        if (found < 0 || (found && unlinkat(store.dir_fd, locator.data(), 0) != 0)) {
            return BlobReply{FS_BLOB_FAILED};
        }
        if (found && !has_blob_reader(store, file)) {
            store.stored_bytes -= file.st_size;
        }
        return BlobReply{!found || fsync(store.dir_fd) == 0 ? FS_BLOB_REPLY : FS_BLOB_FAILED};
    }

    if (request.kind == REQUEST_BLOB_PUT) {
        uint64_t size = blob.ciphertext_size;
        // The stored file includes its hash prefix. Keep the total representable by off_t.
        if (size > store.max_put_bytes ||
            size > static_cast<uint64_t>(std::numeric_limits<off_t>::max()) - HASH_SIZE ||
            store.sessions.size() >= store.session_limit ||
            store.stored_bytes > store.byte_limit ||
            store.reserved_bytes > store.byte_limit - store.stored_bytes ||
            HASH_SIZE + size > store.byte_limit - store.stored_bytes - store.reserved_bytes) {
            return blob_put_reply(buffers, BLOB_PUT_REJECTED);
        }

        std::string stage = store.root + "/.upload-XXXXXX";
        BlobSession& session = store.sessions.try_emplace(msg.id).first->second;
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
                return std::nullopt;
            }
        }
        close_blob(store, msg.id);
        return blob_put_reply(buffers, BLOB_PUT_REJECTED);
    }

    if (store.sessions.size() >= store.session_limit) {
        return BlobReply{FS_BLOB_FAILED};
    }
    BlobSession& session = store.sessions.try_emplace(msg.id).first->second;
    session.kind = REQUEST_BLOB_GET;
    session.fd = openat(store.dir_fd, locator.data(),
                        O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (session.fd < 0) {
        int error = errno;
        store.sessions.erase(msg.id);
        if (account) {
            return BlobReply{error == ENOENT ? FS_ACCOUNT_MISSING : FS_BLOB_FAILED};
        }
        Vec* body = error == ENOENT ? grab_buff(buffers, BLOB_GET_RESPONSE_SIZE) : nullptr;
        if (body) {
            vec_grow_by(body, marshal_blob_get_response(body->b, BLOB_GET_NOT_FOUND));
        }
        return BlobReply{body ? FS_BLOB_REPLY : FS_BLOB_FAILED, body};
    }
    struct stat file;
    if (fstat(session.fd, &file) != 0 || !S_ISREG(file.st_mode) ||
        file.st_size <= HASH_SIZE || !read_all(session.fd, session.hash.b, HASH_SIZE)) {
        store.sessions.erase(msg.id);
        return BlobReply{FS_BLOB_FAILED};
    }
    session.size = file.st_size - HASH_SIZE;
    session.device = file.st_dev;
    session.inode = file.st_ino;
    if (account) {
        if (session.size != ENCRYPTED_ACCOUNT_HEADER_SIZE) {
            close_blob(store, msg.id);
            return BlobReply{FS_BLOB_FAILED};
        }

        Vec* body = grab_buff(buffers, ACCOUNT_RESPONSE_SIZE);
        if (!body || !read_all(session.fd, body->b + ACCOUNT_RESPONSE_METADATA_SIZE, session.size)) {
            put_buff(buffers, body);
            close_blob(store, msg.id);
            return BlobReply{FS_BLOB_FAILED};
        }

        AccountResponseMetadata metadata{
            .account = blob.owner, .hash = session.hash, .peer_key = store.peer_key,
            .size = ENCRYPTED_ACCOUNT_HEADER_SIZE,
        };
        marshal_account_response_metadata(body->b, &metadata);
        vec_grow_by(body, ACCOUNT_RESPONSE_SIZE);
        close_blob(store, msg.id);
        return BlobReply{FS_BLOB_REPLY, body};
    }
    if (msg.code == FS_BLOB_OPEN) {
        // Keep the original open for quota accounting. The receiver owns a separate fd.
        Vec* body = grab_buff(buffers, sizeof(FSBlobRead));
        int fd = body ? fcntl(session.fd, F_DUPFD_CLOEXEC, 3) : -1;
        if (fd < 0) {
            put_buff(buffers, body);
            close_blob(store, msg.id);
            return BlobReply{FS_BLOB_FAILED};
        }

        FSBlobRead read{.hash = session.hash, .size = session.size, .offset = HASH_SIZE};
        vec_write(body, &read, sizeof(read));
        session.read_lease = true;
        return BlobReply{FS_BLOB_OPENED, body, fd};
    }

    return send_blob_chunk(store, buffers, msg.id, session);
}

static BlobReply finish_blob_put(BlobStore& store, BufferStore* buffers,
                                 ConnID id, BlobSession& session) {
    HashT hash = hash_finalize(&session.hasher);
    struct stat previous;
    int found = stat_blob(store.dir_fd, session.locator.data(), previous);
    if (session.transferred != session.size || !hash_is_equal(&hash, &session.hash) ||
        found < 0 || fsync(session.fd) != 0 ||
        renameat(AT_FDCWD, session.staging_path.c_str(), store.dir_fd, session.locator.data()) != 0) {
        close_blob(store, id);
        return blob_put_reply(buffers, BLOB_PUT_REJECTED);
    }

    session.staging_path.clear();
    store.stored_bytes += HASH_SIZE + session.size;
    if (found && !has_blob_reader(store, previous)) {
        store.stored_bytes -= previous.st_size;
    }
    close_blob(store, id);
    // Rename already published the file. A failed directory sync cannot promise rejection.
    if (fsync(store.dir_fd) == 0) {
        return blob_put_reply(buffers, BLOB_PUT_STORED);
    }
    return {FS_BLOB_FAILED};
}

std::optional<BlobReply> handle_blob_message(
    BlobStore& store, const LocalAccounts& locals,
    BufferStore* buffers, const Msg& msg) {
    if (msg.code == FS_BLOB_REQUEST || msg.code == FS_BLOB_OPEN) {
        return begin_blob(store, locals, buffers, msg);
    }
    auto it = store.sessions.find(msg.id);
    if (msg.code == FS_BLOB_ABORT) {
        if (it != store.sessions.end() && !it->second.read_lease) {
            close_blob(store, msg.id);
        }
        return std::nullopt;
    }
    if (msg.code == FS_BLOB_RELEASE) {
        if (msg.reliable && it != store.sessions.end() && it->second.read_lease) {
            close_blob(store, msg.id);
        }
        return std::nullopt;
    }
    if (it == store.sessions.end()) {
        return BlobReply{FS_BLOB_FAILED};
    }
    BlobSession& session = it->second;
    if (session.read_lease) {
        return BlobReply{FS_BLOB_FAILED};
    }
    if (msg.code == FS_BLOB_NEXT && session.kind == REQUEST_BLOB_GET) {
        return send_blob_chunk(store, buffers, msg.id, session);
    }
    if (msg.code == FS_BLOB_END && session.kind == REQUEST_BLOB_PUT) {
        return finish_blob_put(store, buffers, msg.id, session);
    }
    if (msg.code == FS_BLOB_DATA && session.kind == REQUEST_BLOB_PUT) {
        const Vec* data = msg.data;
        if (!data || !data->b || !data->len || data->len > data->cap ||
            data->len > session.size - session.transferred ||
            !write_all(session.fd, data->b, data->len)) {
            close_blob(store, msg.id);
            return blob_put_reply(buffers, BLOB_PUT_REJECTED);
        }
        hash_update(&session.hasher, data->b, data->len);
        session.transferred += data->len;
        session.deadline = std::chrono::steady_clock::now() + BLOB_IDLE_TIMEOUT;
        return std::nullopt;
    }

    close_blob(store, msg.id);
    return BlobReply{FS_BLOB_FAILED};
}

void expire_blobs(BlobStore& store) {
    auto now = std::chrono::steady_clock::now();
    for (auto it = store.sessions.begin(); it != store.sessions.end();) {
        const auto& [id, session] = *it++;
        // A handed-off read stays charged until the receiver closes it and releases the id.
        if (!session.read_lease && session.deadline <= now) {
            close_blob(store, id);
        }
    }
}
