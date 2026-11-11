/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "manager.h"
#include <algorithm>
#include <cerrno>
#include <filesystem>
#include <fcntl.h>
#include <utility>

static constexpr uint64_t MAX_BLOB_SIZE = 64 * 1024 * 1024;
static constexpr auto BLOB_IDLE_TIMEOUT = std::chrono::seconds(60);

BlobSession::~BlobSession() {
    if (fd >= 0) {
        close(fd);
    }
    if (!staging_path.empty()) {
        unlink(staging_path.c_str());
    }
}

bool FS::open_blob_store() {
    const std::string root = fs_root_ + "/blobs";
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
            if (size > UINT64_MAX - blob_bytes_) {
                return false;
            }
            blob_bytes_ += size;
        }
    }
    blob_dir_ = open(root.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    return blob_dir_ >= 0;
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

void FS::reply_blob(ConnID id, FSBlobMessage code, Vec* body) {
    Msg* reply = consume_msg(free_out_msgs_);
    if (!reply) {
        put_buff(buffers_, body);
        return;
    }
    *reply = Msg{.too = ACTOR_RPC, .from = ACTOR_FS, .id = id, .code = code,
                 .priority = PRIORITY_WORK, .data = body};
}

void FS::reply_blob_put(ConnID id, BlobPutStatus status) {
    Vec* body = grab_buff(buffers_, BLOB_PUT_RESPONSE_SIZE);
    if (!body) {
        reply_blob(id, FS_BLOB_FAILED);
        return;
    }
    vec_grow_by(body, marshal_blob_put_response(body->b, status));
    reply_blob(id, FS_BLOB_REPLY, body);
}

bool FS::has_blob_reader(const struct stat& file, const BlobSession* except) const {
    for (const auto& [id, session] : blob_sessions_) {
        if (&session != except && session.kind == REQUEST_BLOB_GET &&
            session.device == file.st_dev && session.inode == file.st_ino) {
            return true;
        }
    }
    return false;
}

void FS::close_blob(ConnID id) {
    auto it = blob_sessions_.find(id);
    if (it == blob_sessions_.end()) {
        return;
    }
    const BlobSession& session = it->second;
    if (session.kind == REQUEST_BLOB_PUT) {
        blob_reserved_ -= HASH_SIZE + session.size;
    } else {
        // A replacement leaves the old file readable through existing descriptors.
        struct stat file;
        if (fstat(session.fd, &file) == 0 && !file.st_nlink && !has_blob_reader(file, &session)) {
            blob_bytes_ -= file.st_size;
        }
    }
    blob_sessions_.erase(it);
}

void FS::begin_blob(const Msg& msg) {
    Request request{};
    if (!msg.data || !msg.data->b || msg.data->len > msg.data->cap ||
        !msg.id || blob_sessions_.contains(msg.id) ||
        parse_request(&request, msg.data->b, msg.data->len) != 0 ||
        (request.kind != REQUEST_BLOB_PUT && request.kind != REQUEST_BLOB_GET &&
         request.kind != REQUEST_BLOB_DELETE)) {
        reply_blob(msg.id, FS_BLOB_FAILED);
        return;
    }

    const BlobRequest& blob = request.data.blob;
    if (!locals_.contains(blob.owner) ||
        (request.kind != REQUEST_BLOB_GET && !verify_blob_request_signature(&request))) {
        if (request.kind == REQUEST_BLOB_PUT) {
            reply_blob_put(msg.id, BLOB_PUT_REJECTED);
        } else {
            reply_blob(msg.id, FS_BLOB_FAILED);
        }
        return;
    }
    HashT hash;
    blob_locator(&hash, &blob.label, &blob.owner);
    std::array<char, 2 * HASH_SIZE + 1> locator;
    sodium_bin2hex(locator.data(), locator.size(), hash.b, HASH_SIZE);

    if (request.kind == REQUEST_BLOB_DELETE) {
        struct stat file;
        int found = stat_blob(blob_dir_, locator.data(), file);
        if (found < 0 || (found && unlinkat(blob_dir_, locator.data(), 0) != 0)) {
            reply_blob(msg.id, FS_BLOB_FAILED);
            return;
        }
        if (found && !has_blob_reader(file)) {
            blob_bytes_ -= file.st_size;
        }
        reply_blob(msg.id, !found || fsync(blob_dir_) == 0 ? FS_BLOB_REPLY : FS_BLOB_FAILED);
        return;
    }

    if (request.kind == REQUEST_BLOB_PUT) {
        uint64_t size = blob.ciphertext_size;
        if (size > MAX_BLOB_SIZE || blob_sessions_.size() >= blob_session_cap_ ||
            blob_bytes_ > allotted_space || blob_reserved_ > allotted_space - blob_bytes_ ||
            HASH_SIZE + size > allotted_space - blob_bytes_ - blob_reserved_) {
            reply_blob_put(msg.id, BLOB_PUT_REJECTED);
            return;
        }
        std::string stage = fs_root_ + "/blobs/.upload-XXXXXX";
        BlobSession& session = blob_sessions_.try_emplace(msg.id).first->second;
        session.kind = REQUEST_BLOB_PUT;
        session.size = size;
        session.locator = locator;
        session.hash = blob.ciphertext_hash;
        session.hasher = new_hasher();
        session.deadline = std::chrono::steady_clock::now() + BLOB_IDLE_TIMEOUT;
        blob_reserved_ += HASH_SIZE + size;
        session.fd = mkostemp(stage.data(), O_CLOEXEC);
        if (session.fd >= 0) {
            session.staging_path = std::move(stage);
            if (write_all(session.fd, session.hash.b, HASH_SIZE)) {
                return;
            }
        }
        close_blob(msg.id);
        reply_blob_put(msg.id, BLOB_PUT_REJECTED);
        return;
    }

    if (blob_sessions_.size() >= blob_session_cap_) {
        reply_blob(msg.id, FS_BLOB_FAILED);
        return;
    }
    BlobSession& session = blob_sessions_.try_emplace(msg.id).first->second;
    session.kind = REQUEST_BLOB_GET;
    session.fd = openat(blob_dir_, locator.data(), O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (session.fd < 0) {
        int error = errno;
        blob_sessions_.erase(msg.id);
        Vec* body = error == ENOENT ? grab_buff(buffers_, BLOB_GET_RESPONSE_SIZE) : nullptr;
        if (body) {
            vec_grow_by(body, marshal_blob_get_response(body->b, BLOB_GET_NOT_FOUND));
        }
        reply_blob(msg.id, body ? FS_BLOB_REPLY : FS_BLOB_FAILED, body);
        return;
    }
    struct stat file;
    if (fstat(session.fd, &file) != 0 || !S_ISREG(file.st_mode) ||
        file.st_size <= HASH_SIZE || !read_all(session.fd, session.hash.b, HASH_SIZE)) {
        blob_sessions_.erase(msg.id);
        reply_blob(msg.id, FS_BLOB_FAILED);
        return;
    }
    session.size = file.st_size - HASH_SIZE;
    session.device = file.st_dev;
    session.inode = file.st_ino;
    send_blob_chunk(msg.id, session);
}

void FS::send_blob_chunk(ConnID id, BlobSession& session) {
    const bool first = session.transferred == 0;
    const size_t prefix = HASH_SIZE + (first ? sizeof(uint64_t) : 0);
    const size_t size = std::min<uint64_t>(BUFF_XL - prefix, session.size - session.transferred);
    Vec* body = grab_buff(buffers_, static_cast<uint16_t>(prefix + size));
    if (!body || !read_all(session.fd, body->b + prefix, size)) {
        put_buff(buffers_, body);
        close_blob(id);
        reply_blob(id, FS_BLOB_FAILED);
        return;
    }
    vec_write(body, session.hash.b, HASH_SIZE);
    if (first) {
        vec_write(body, &session.size, sizeof(session.size));
    }
    vec_grow_by(body, size);
    session.transferred += size;
    bool done = session.transferred == session.size;
    if (done) {
        close_blob(id);
    } else {
        session.deadline = std::chrono::steady_clock::now() + BLOB_IDLE_TIMEOUT;
    }
    reply_blob(id, done ? FS_BLOB_REPLY : FS_BLOB_MORE, body);
}

void FS::finish_blob_put(ConnID id, BlobSession& session) {
    HashT hash = hash_finalize(&session.hasher);
    struct stat previous;
    int found = stat_blob(blob_dir_, session.locator.data(), previous);
    if (session.transferred != session.size || !hash_is_equal(&hash, &session.hash) ||
        found < 0 || fsync(session.fd) != 0 ||
        renameat(AT_FDCWD, session.staging_path.c_str(), blob_dir_, session.locator.data()) != 0) {
        close_blob(id);
        reply_blob_put(id, BLOB_PUT_REJECTED);
        return;
    }

    session.staging_path.clear();
    blob_bytes_ += HASH_SIZE + session.size;
    if (found && !has_blob_reader(previous)) {
        blob_bytes_ -= previous.st_size;
    }
    close_blob(id);
    // Rename already published the file. A failed directory sync cannot promise rejection.
    if (fsync(blob_dir_) == 0) {
        reply_blob_put(id, BLOB_PUT_STORED);
    } else {
        reply_blob(id, FS_BLOB_FAILED);
    }
}

void FS::handle_blob_message(const Msg& msg) {
    if (msg.code == FS_BLOB_REQUEST) {
        begin_blob(msg);
        return;
    }
    if (msg.code == FS_BLOB_ABORT) {
        close_blob(msg.id);
        return;
    }

    auto it = blob_sessions_.find(msg.id);
    if (it == blob_sessions_.end()) {
        reply_blob(msg.id, FS_BLOB_FAILED);
        return;
    }
    BlobSession& session = it->second;
    if (msg.code == FS_BLOB_NEXT && session.kind == REQUEST_BLOB_GET) {
        send_blob_chunk(msg.id, session);
    } else if (msg.code == FS_BLOB_END && session.kind == REQUEST_BLOB_PUT) {
        finish_blob_put(msg.id, session);
    } else if (msg.code == FS_BLOB_DATA && session.kind == REQUEST_BLOB_PUT) {
        const Vec* data = msg.data;
        if (!data || !data->b || !data->len || data->len > data->cap ||
            data->len > session.size - session.transferred ||
            !write_all(session.fd, data->b, data->len)) {
            close_blob(msg.id);
            reply_blob_put(msg.id, BLOB_PUT_REJECTED);
            return;
        }
        hash_update(&session.hasher, data->b, data->len);
        session.transferred += data->len;
        session.deadline = std::chrono::steady_clock::now() + BLOB_IDLE_TIMEOUT;
    } else {
        close_blob(msg.id);
        reply_blob(msg.id, FS_BLOB_FAILED);
    }
}

void FS::expire_blobs() {
    auto now = std::chrono::steady_clock::now();
    for (auto it = blob_sessions_.begin(); it != blob_sessions_.end();) {
        const auto& [id, session] = *it++;
        if (session.deadline <= now) {
            close_blob(id);
        }
    }
}
