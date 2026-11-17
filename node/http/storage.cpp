/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "storage.h"
#include "connection.h"
#include "response.h"
#include "sz_node/fs.h"
#include <cstdio>
#include <cstring>

void submit_blob_step(BufferStore* buffers, MsgBuffer* outgoing, ConnID id,
                      HttpConnection& connection) {
    BlobRequestState& blob = connection.blob;
    if (blob.in_flight || blob.waiting_reply || blob.ended ||
        !msg_has_room(outgoing, PRIORITY_WORK)) {
        return;
    }

    int code;
    Vec* data = nullptr;
    bool get = blob.kind == REQUEST_BLOB_GET;
    if (get && blob.started) {
        if (connection.fd >= 0) {
            return;
        }
        code = FS_BLOB_RELEASE;
        blob.ended = true;
    } else if (connection.fd < 0 || !connection.response.empty()) {
        if (!blob.started) {
            return;
        }
        code = FS_BLOB_ABORT;
        blob.ended = true;
    } else if (!blob.started) {
        if (blob.header_size != blob.header_limit ||
            (blob.kind != REQUEST_BLOB_PUT && !connection.request_done)) {
            return;
        }
        if (is_http_batch_request(blob.kind)) {
            data = blob.upload_buffer;
            blob.upload_buffer = nullptr;
            code = blob.kind == REQUEST_QUEUE_VOUCHERS ? FS_VOUCHER_BATCH : FS_PERMISSION_BATCH;
        } else {
            data = grab_buff(buffers, BUFF_XXS);
            if (!data) {
                connection.response = http_response::FAILED;
                return;
            }
            vec_write(data, blob.header.data(), blob.header_size);
            code = get ? FS_BLOB_OPEN : FS_BLOB_REQUEST;
        }
        blob.started = true;
        blob.ended = blob.kind != REQUEST_BLOB_PUT && !get;
    } else if (blob.upload_buffer && blob.upload_buffer->len &&
               (connection.request_done || blob.upload_buffer->len == blob.upload_buffer->cap)) {
        code = FS_BLOB_DATA;
        data = blob.upload_buffer;
        blob.upload_buffer = nullptr;
    } else if (connection.request_done) {
        code = FS_BLOB_END;
        blob.ended = true;
    } else {
        return;
    }

    *consume_msg(outgoing) = Msg{
        .too = ACTOR_FS, .from = ACTOR_RPC, .reliable = true, .id = id,
        .code = code, .priority = PRIORITY_WORK, .data = data,
    };
    blob.in_flight = true;
}

static void prepare_blob_response(HttpConnection& connection, Msg& msg) {
    if (msg.code == FS_ACCOUNT_MISSING) {
        connection.response = http_response::NOT_FOUND;
        return;
    }
    if (connection.blob.kind == REQUEST_BLOB_DELETE) {
        if (msg.code == FS_BLOB_REPLY && !msg.data) {
            connection.response = http_response::NO_CONTENT;
        } else {
            connection.response =
                msg.code == FS_BLOB_DENIED ? http_response::FORBIDDEN : http_response::FAILED;
        }
        return;
    }

    bool get = connection.blob.kind == REQUEST_BLOB_GET;
    bool opened = get && msg.code == FS_BLOB_OPENED;
    size_t metadata_size = get ? BLOB_GET_RESPONSE_SIZE : BLOB_PUT_RESPONSE_SIZE;
    if (connection.blob.kind == REQUEST_ACCOUNT) {
        metadata_size = ACCOUNT_RESPONSE_SIZE;
    } else if (connection.blob.kind == REQUEST_QUEUE_VOUCHERS) {
        metadata_size = VOUCHER_BATCH_RESPONSE_SIZE;
    } else if (is_http_batch_request(connection.blob.kind)) {
        metadata_size = HASH_BATCH_RESPONSE_SIZE;
    }
    uint64_t length = metadata_size;
    if (opened && msg.data && msg.data->len == sizeof(FSBlobRead) && msg.owned_fd) {
        auto& download = connection.download;
        memcpy(&download.file, msg.data->b, sizeof(download.file));
        download.fd = msg_take_fd(&msg);
        metadata_size = BLOB_GET_HEADER_SIZE;
        length = metadata_size + download.file.size;
    } else if (msg.code != FS_BLOB_REPLY || !msg.data || msg.data->len != metadata_size) {
        connection.response = http_response::FAILED;
        return;
    }

    auto& bytes = connection.response_bytes;
    int header = std::snprintf(bytes.data(), bytes.size(),
        "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: application/octet-stream\r\n"
        "Content-Length: %llu\r\n\r\n", static_cast<unsigned long long>(length));
    if (header < 0 || static_cast<size_t>(header) + metadata_size > bytes.size()) {
        connection.download.close_file();
        connection.response = http_response::FAILED;
        return;
    }

    char* body = bytes.data() + header;
    if (opened) {
        const FSBlobRead& file = connection.download.file;
        marshal_blob_get_header(reinterpret_cast<uint8_t*>(body), &file.hash, file.size);
    } else {
        memcpy(body, msg.data->b, metadata_size);
    }
    connection.response = {bytes.data(), static_cast<size_t>(header) + metadata_size};
}

void handle_blob_reply(BufferStore* buffers, HttpConnection& connection, Msg& msg) {
    BlobRequestState& blob = connection.blob;
    if (msg.is_wiped && msg.from == ACTOR_RPC) {
        blob.in_flight = false;
        // The buffer return and reply use separate queues and can arrive in either order.
        blob.waiting_reply = !blob.got_reply &&
            (msg.code == FS_BLOB_REPLY || msg.code == FS_BLOB_FAILED ||
             msg.code == FS_BLOB_OPENED || msg.code == FS_BLOB_DENIED ||
             msg.code == FS_ACCOUNT_MISSING);
        if (msg.code == FS_BLOB_DATA && connection.fd >= 0 &&
            !connection.request_done && connection.response.empty()) {
            // FS already reset the buffer cursor. Refill it on the next socket read.
            blob.upload_buffer = msg.data;
        } else {
            put_buff(buffers, msg.data);
        }
        msg.data = nullptr;
    } else if (msg.from == ACTOR_FS) {
        blob.got_reply = true;
        blob.ended = msg.code != FS_BLOB_OPENED;
        blob.waiting_reply = false;
        if (connection.fd >= 0 && connection.response.empty()) {
            prepare_blob_response(connection, msg);
        }
    }
}
