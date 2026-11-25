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
        Vec* chunk = connection.download_chunk;
        bool sent = chunk && !vec_remaining(chunk);
        if (sent && (connection.fd >= 0 || connection.download_final)) {
            code = FS_BLOB_NEXT;
            blob.ended = connection.download_final;
        } else if (connection.fd < 0) {
            code = FS_BLOB_ABORT;
            blob.ended = true;
        } else {
            return;
        }
        data = chunk;
        connection.download_chunk = nullptr;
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
        if (blob.kind == REQUEST_QUEUE_INBOX || is_http_batch_request(blob.kind)) {
            data = blob.upload_buffer;
            blob.upload_buffer = nullptr;
            switch (blob.kind) {
                case REQUEST_QUEUE_VOUCHERS: code = FS_VOUCHER_BATCH; break;
                case REQUEST_QUEUE_INBOX: code = FS_QUEUE_INBOX; break;
                case REQUEST_VOUCHER_INBOX_ACK: code = FS_VOUCHER_INBOX_ACK; break;
                default: code = FS_PERMISSION_BATCH; break;
            }
        } else {
            data = grab_buff(buffers, BUFF_512);
            if (!data) {
                connection.response = http_response::FAILED;
                return;
            }
            vec_write(data, blob.header.data(), blob.header_size);
            switch (blob.kind) {
                case REQUEST_INBOX_GET: code = FS_INBOX_GET; break;
                case REQUEST_VOUCHER_INBOX_GET: code = FS_VOUCHER_INBOX_GET; break;
                default: code = FS_BLOB_REQUEST; break;
            }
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
    blob.got_reply = false;
}

static void prepare_blob_response(HttpConnection& connection, Msg& msg, bool download) {
    if (msg.code == FS_ACCOUNT_MISSING) {
        connection.response = http_response::NOT_FOUND;
        return;
    }

    RequestKind kind = connection.blob.kind;
    bool get = kind == REQUEST_BLOB_GET;
    bool deleting = kind == REQUEST_BLOB_DELETE;
    size_t metadata_size = get ? BLOB_GET_RESPONSE_SIZE : BLOB_PUT_RESPONSE_SIZE;
    if (deleting) {
        metadata_size = BLOB_DELETE_RESPONSE_SIZE;
    } else if (kind == REQUEST_ACCOUNT) {
        metadata_size = ACCOUNT_RESPONSE_SIZE;
    } else if (connection.blob.kind == REQUEST_QUEUE_VOUCHERS) {
        metadata_size = VOUCHER_BATCH_RESPONSE_SIZE;
    } else if (connection.blob.kind == REQUEST_QUEUE_INBOX) {
        metadata_size = INBOX_SUBMISSION_REPLY_SIZE;
    } else if (is_http_batch_request(connection.blob.kind)) {
        metadata_size = HASH_BATCH_RESPONSE_SIZE;
    }
    uint64_t length = metadata_size;
    bool inbox_page = kind == REQUEST_INBOX_GET || kind == REQUEST_VOUCHER_INBOX_GET;
    if (inbox_page) {
        InboxResponse inbox;
        if (msg.code != FS_BLOB_REPLY || !msg.data || msg.data->len < INBOX_GET_RESPONSE_SIZE ||
            parse_inbox_response(&inbox, kind, msg.data->b,
                                 INBOX_GET_RESPONSE_SIZE) != 0 ||
            inbox.page_size != msg.data->len - INBOX_GET_RESPONSE_SIZE) {
            connection.response = http_response::FAILED;
            return;
        }
        length = msg.data->len;
        metadata_size = 0;
    } else if (download) {
        HashT hash;
        uint64_t size;
        if (parse_blob_get_header(&hash, &size, msg.data->b, BLOB_GET_HEADER_SIZE) != 0) {
            connection.deadline = Clock::now();
            return;
        }
        length = BLOB_GET_HEADER_SIZE + size;
        metadata_size = 0; // The shared GET header stays in the first FS chunk.
    } else if (deleting) {
        if (msg.code != FS_BLOB_REPLY || msg.data) {
            connection.response =
                msg.code == FS_BLOB_DENIED ? http_response::FORBIDDEN : http_response::FAILED;
            return;
        }
    } else if (msg.code != FS_BLOB_REPLY || !msg.data || msg.data->len != metadata_size) {
        connection.response = http_response::FAILED;
        return;
    }

    auto& bytes = connection.response_bytes;
    int header = std::snprintf(bytes.data(), bytes.size(),
        "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: application/octet-stream\r\n"
        "Content-Length: %llu\r\n\r\n", static_cast<unsigned long long>(length));
    if (header < 0 || static_cast<size_t>(header) + metadata_size > bytes.size()) {
        connection.deadline = Clock::now();
        return;
    }

    if (deleting) {
        marshal_blob_delete_response(reinterpret_cast<uint8_t*>(bytes.data() + header));
    } else if (metadata_size) {
        memcpy(bytes.data() + header, msg.data->b, metadata_size);
    }
    connection.response = {bytes.data(), static_cast<size_t>(header) + metadata_size};
    if (inbox_page) {
        // The complete page is already in an FS buffer. Send it after the HTTP header.
        msg.data->c = msg.data->b;
        connection.download_chunk = msg.data;
        msg.data = nullptr;
    }
}

void handle_blob_reply(BufferStore* buffers, HttpConnection& connection, Msg& msg) {
    BlobRequestState& blob = connection.blob;
    if (msg.is_wiped && msg.from == ACTOR_RPC) {
        blob.in_flight = false;
        // The buffer return and reply use separate queues and can arrive in either order.
        blob.waiting_reply = !blob.got_reply &&
            (msg.code == FS_BLOB_REPLY || msg.code == FS_BLOB_FAILED ||
             msg.code == FS_BLOB_MORE || msg.code == FS_BLOB_DENIED ||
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
        blob.waiting_reply = false;
        bool download = blob.kind == REQUEST_BLOB_GET && msg.data &&
            (msg.code == FS_BLOB_MORE || msg.code == FS_BLOB_REPLY) &&
            (connection.download_started || msg.data->len > BLOB_GET_HEADER_SIZE);
        blob.ended = !download;
        if (connection.fd >= 0 && !connection.download_started && connection.response.empty()) {
            prepare_blob_response(connection, msg, download);
        }
        if (download) {
            connection.download_started = true;
            connection.download_final = msg.code == FS_BLOB_REPLY;
            connection.download_chunk = msg.data;
            msg.data = nullptr;
        }
    }
}
