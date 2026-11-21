/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "request.h"
#include "connection.h"
#include "response.h"
#include "static_files.h"
#include "transport.h"
#include <algorithm>
#include <cstring>

static constexpr size_t MAX_REQUEST_BYTES = 16 * 1024;
static_assert(PERMISSION_BATCH_MAX_SIZE <= BUFF_1M);
static_assert(VOUCHER_BATCH_MAX_SIZE <= BUFF_1M);
static_assert(HASH_BATCH_HEADER_SIZE == VOUCHER_BATCH_HEADER_SIZE);
static_assert(INBOX_GET_REQUEST_SIZE <= BLOB_PUT_REQUEST_SIZE);

bool is_http_batch_request(RequestKind kind) {
    return kind == REQUEST_NEW_PERMISSIONS || kind == REQUEST_REVOKE_PERMISSIONS ||
        kind == REQUEST_QUEUE_VOUCHERS || kind == REQUEST_VOUCHER_INBOX_ACK;
}

bool read_http_request(HttpConnection& connection) {
    auto& bytes = connection.read_bytes;
    RequestKind kind = connection.blob.kind;
    bool capped = !connection.headers_done ||
        (kind != REQUEST_BLOB_PUT && !is_http_batch_request(kind));
    size_t available = capped ? MAX_REQUEST_BYTES - connection.received : bytes.size();
    if (const Vec* upload = connection.blob.upload_buffer; upload && kind == REQUEST_BLOB_PUT) {
        // Decoded body bytes cannot exceed the number of socket bytes read here.
        available = std::min(available, upload->cap - upload->len);
    }
    if (!available) {
        return true;
    }

    ssize_t n = read_http_socket(connection, std::min(available, bytes.size()));
    if (n <= 0) {
        return n < 0;
    }

    connection.received += n;
    connection.deadline = Clock::now() + CONNECTION_TIMEOUT;
    llhttp_errno_t result = llhttp_execute(&connection.parser, bytes.data(), n);
    kind = connection.blob.kind;
    if (result == HPE_OK && kind != REQUEST_BLOB_PUT && !is_http_batch_request(kind) &&
        connection.received == MAX_REQUEST_BYTES) {
        connection.response = http_response::TOO_LARGE;
    } else if (result != HPE_OK && !connection.request_done && connection.response.empty()) {
        connection.response = http_response::BAD_REQUEST;
    }
    return true;
}

static int read_target(llhttp_t* parser, const char* bytes, size_t size) {
    auto& connection = *static_cast<HttpConnection*>(parser->data);
    if (connection.target_size <= connection.target.size() &&
        size <= connection.target.size() - connection.target_size) {
        memcpy(connection.target.data() + connection.target_size, bytes, size);
        connection.target_size += size;
    } else {
        connection.target_size = connection.target.size() + 1;
    }
    return 0;
}

static int finish_headers(llhttp_t* parser) {
    auto& connection = *static_cast<HttpConnection*>(parser->data);
    std::string_view target(connection.target.data(),
                            std::min(connection.target_size, connection.target.size()));
    auto method = llhttp_get_method(parser);
    bool post = method == HTTP_POST;
    bool exact = connection.target_size == target.size();
    connection.is_blob = post && exact && target == "/social";
    if (parser->upgrade) {
        connection.response = http_response::BAD_REQUEST;
    } else if (exact && connection.site_root >= 0 && (method == HTTP_GET || method == HTTP_HEAD)) {
        serve_static_file(connection, target, method == HTTP_HEAD);
        connection.request_done = true;
    } else if (!connection.is_blob && !(post && exact && target == "/health")) {
        connection.response = http_response::NOT_FOUND;
    } else if (!connection.is_blob && parser->content_length >= MAX_REQUEST_BYTES) {
        connection.response = http_response::TOO_LARGE;
    } else {
        connection.headers_done = true;
        return 0;
    }
    return static_cast<int>(HPE_PAUSED);
}

static int read_body(llhttp_t* parser, const char* bytes, size_t size) {
    auto& connection = *static_cast<HttpConnection*>(parser->data);
    if (!connection.is_blob) {
        return 0;
    }
    BlobRequestState& blob = connection.blob;

    // HTTP reads may split the shared header or include the first ciphertext bytes.
    while (blob.header_size < blob.header_limit) {
        size_t take = std::min(size, blob.header_limit - blob.header_size);
        memcpy(blob.header.data() + blob.header_size, bytes, take);
        blob.header_size += take;
        bytes += take;
        size -= take;
        if (blob.header_size < blob.header_limit) {
            return 0;
        }

        if (blob.header_limit == REQUEST_HEADER_SIZE) {
            // The shared header starts with version:u16 and request kind:u16.
            uint16_t kind = (static_cast<uint16_t>(blob.header[2]) << 8) | blob.header[3];
            switch (kind) {
            case REQUEST_ACCOUNT:
                blob.header_limit = ACCOUNT_REQUEST_HEADER_SIZE;
                break;
            case REQUEST_BLOB_GET:
                blob.header_limit = BLOB_GET_REQUEST_SIZE;
                break;
            case REQUEST_BLOB_PUT:
                blob.header_limit = BLOB_PUT_REQUEST_SIZE;
                break;
            case REQUEST_BLOB_DELETE:
                blob.header_limit = BLOB_DELETE_REQUEST_SIZE;
                break;
            case REQUEST_NEW_PERMISSIONS:
            case REQUEST_REVOKE_PERMISSIONS:
            case REQUEST_QUEUE_VOUCHERS:
            case REQUEST_VOUCHER_INBOX_ACK:
                blob.header_limit = HASH_BATCH_HEADER_SIZE;
                break;
            case REQUEST_INBOX_GET:
            case REQUEST_VOUCHER_INBOX_GET:
                blob.header_limit = INBOX_GET_REQUEST_SIZE;
                break;
            case REQUEST_QUEUE_INBOX:
                blob.header_limit = INBOX_SUBMISSION_HEADER_SIZE;
                break;
            default:
                connection.response = http_response::BAD_REQUEST;
                return -1;
            }
            blob.kind = static_cast<RequestKind>(kind);
            continue;
        }

        if (blob.kind == REQUEST_ACCOUNT && blob.header_limit == ACCOUNT_REQUEST_HEADER_SIZE) {
            // The username length follows the version and kind.
            size_t length = (static_cast<size_t>(blob.header[4]) << 8) | blob.header[5];
            if (!length || length > ACCOUNT_USERNAME_MAX) {
                connection.response = http_response::BAD_REQUEST;
                return -1;
            }
            blob.header_limit += length;
            continue;
        }

        if (blob.kind == REQUEST_QUEUE_INBOX || is_http_batch_request(blob.kind)) {
            size_t total = 0;
            if (blob.kind == REQUEST_QUEUE_INBOX) {
                total = inbox_submission_size(blob.header.data(), blob.header_size);
            } else {
                // The count is big-endian and determines the complete signed body size.
                uint32_t count = 0;
                for (size_t i = HASH_BATCH_HEADER_SIZE - sizeof(count); i < HASH_BATCH_HEADER_SIZE; ++i) {
                    count = (count << 8) | blob.header[i];
                }
                bool vouchers = blob.kind == REQUEST_QUEUE_VOUCHERS;
                uint32_t max_count = vouchers ? VOUCHER_BATCH_MAX_COUNT : PERMISSION_BATCH_MAX_COUNT;
                if (count && count <= max_count) {
                    size_t entry_size = vouchers ? VOUCHER_SUBMISSION_SIZE : HASH_SIZE;
                    total = blob.header_limit + count * entry_size + SIGNATURE_SIZE;
                }
            }
            if (!total) {
                connection.response = http_response::BAD_REQUEST;
                return -1;
            }
            blob.upload_buffer = grab_buff(connection.buffers, total);
            if (!blob.upload_buffer) {
                connection.response = http_response::FAILED;
                return -1;
            }
            vec_write(blob.upload_buffer, blob.header.data(), blob.header_size);
            blob.remaining = total - blob.header_size;
            break;
        }

        Request request{};
        if (parse_request(&request, blob.header.data(), blob.header_size) != 0) {
            connection.response = http_response::BAD_REQUEST;
            return -1;
        }
        if (blob.kind == REQUEST_BLOB_PUT) {
            blob.remaining = request.data.blob.ciphertext_size;
        }
    }

    if (size > blob.remaining) {
        connection.response = http_response::BAD_REQUEST;
        return -1;
    }
    if (size) {
        if (!blob.upload_buffer) {
            size_t capacity = std::min<uint64_t>(blob.remaining, BUFF_1M);
            // Small uploads still need only one fitting buffer.
            blob.upload_buffer = grab_buff(connection.buffers, capacity);
        }
        if (!blob.upload_buffer || !vec_write(blob.upload_buffer, bytes, size)) {
            connection.response = http_response::FAILED;
            return -1;
        }
        blob.remaining -= size;
    }
    return 0;
}

static int finish_request(llhttp_t* parser) {
    auto& connection = *static_cast<HttpConnection*>(parser->data);
    connection.request_done = true;
    if (!connection.is_blob) {
        connection.response = http_response::OK;
    } else if (connection.blob.kind == RequestKind{} ||
               connection.blob.header_size != connection.blob.header_limit ||
               connection.blob.remaining) {
        connection.response = http_response::BAD_REQUEST;
    }
    return static_cast<int>(HPE_PAUSED);
}

void init_http_request_settings(llhttp_settings_t& settings) {
    llhttp_settings_init(&settings);
    settings.on_url = read_target;
    settings.on_headers_complete = finish_headers;
    settings.on_body = read_body;
    settings.on_message_complete = finish_request;
}
