/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "sz_common/requests/requests.h"

static uint64_t read_uint(const uint8_t* p, size_t n) {
    uint64_t v = 0;

    for (size_t i = 0; i < n; i++) {
        v = (v << 8) | p[i];
    }

    return v;
}

static void write_uint(
    uint8_t* p,
    uint64_t v,
    size_t n
) {
    while (n) {
        p[--n] = (uint8_t)v;
        v >>= 8;
    }
}

size_t account_username_size(const char* username) {
    if (!username) { return 0; }

    size_t n = 0;
    while (n <= ACCOUNT_USERNAME_MAX && username[n]) {
        n++;
    }

    return n && n <= ACCOUNT_USERNAME_MAX ? n : 0;
}

size_t marshal_account_request(
    uint8_t out[6 + ACCOUNT_USERNAME_MAX],
    const char* username
) {
    size_t n = account_username_size(username);
    if (!out || !n) {
        return 0;
    }

    write_uint(out, 1, 2);
    write_uint(out + 2, REQUEST_ACCOUNT, 2);
    write_uint(out + 4, n, 2);
    memcpy(out + 6, username, n);

    return 6 + n;
}

size_t marshal_blob_request(uint8_t* out, const Request* request) {
    size_t size;
    switch (request->kind) {
    case REQUEST_BLOB_GET:
        size = BLOB_GET_REQUEST_SIZE;
        break;
    case REQUEST_BLOB_PUT:
        if (!request->data.blob.ciphertext_size) {
            return 0;
        }
        size = BLOB_PUT_REQUEST_SIZE;
        break;
    case REQUEST_BLOB_DELETE:
        size = BLOB_DELETE_REQUEST_SIZE;
        break;
    default:
        return 0;
    }

    const BlobRequest* blob = &request->data.blob;
    write_uint(out, 1, 2);
    write_uint(out + 2, request->kind, 2);
    memcpy(out + 4, blob->owner.b, KEY_SIZE);
    memcpy(out + 36, blob->label.b, HASH_SIZE);

    uint8_t* tail = out + BLOB_GET_REQUEST_SIZE;
    if (request->kind == REQUEST_BLOB_PUT) {
        memcpy(tail, blob->ciphertext_hash.b, HASH_SIZE);
        tail += HASH_SIZE;
        write_uint(tail, blob->ciphertext_size, 8);
        tail += 8;
    }
    if (request->kind != REQUEST_BLOB_GET) {
        memcpy(tail, blob->signature.b, SIGNATURE_SIZE);
    }

    return size;
}

size_t marshal_hash_batch_request(uint8_t* out, const Request* request) {
    if (request->kind != REQUEST_NEW_PERMISSIONS &&
        request->kind != REQUEST_PUBLISH_VOUCHERS &&
        request->kind != REQUEST_REVOKE_PERMISSIONS &&
        request->kind != REQUEST_FETCH_PACKAGES) {
        return 0;
    }

    const HashBatch* batch = &request->data.hash_batch;
    if (request->kind == REQUEST_FETCH_PACKAGES &&
        (!batch->count || batch->count > PACKAGE_FETCH_MAX_COUNT || !batch->hashes)) {
        return 0;
    }

    size_t expiry_size = request->kind == REQUEST_PUBLISH_VOUCHERS ? 8 : 0;
    uint64_t size = HASH_BATCH_REQUEST_BASE_SIZE + expiry_size
        + (uint64_t)batch->count * HASH_SIZE;
    if (size > SIZE_MAX) {
        return 0;
    }

    write_uint(out, 1, 2);
    write_uint(out + 2, request->kind, 2);
    memcpy(out + 4, batch->owner.b, KEY_SIZE);
    write_uint(out + 36, batch->count, 4);

    uint8_t* hashes = out + HASH_BATCH_HEADER_SIZE;
    if (expiry_size) {
        write_uint(hashes, batch->expires, expiry_size);
        hashes += expiry_size;
    }

    size_t hash_size = (size_t)batch->count * HASH_SIZE;
    if (hash_size) {
        memcpy(hashes, batch->hashes, hash_size);
    }
    memcpy(hashes + hash_size, batch->signature.b, SIGNATURE_SIZE);
    return (size_t)size;
}

size_t marshal_voucher_batch_request(
    uint8_t out[VOUCHER_BATCH_HEADER_SIZE], const Request* request
) {
    const VoucherBatch* batch = &request->data.voucher_batch;
    if (request->kind != REQUEST_QUEUE_VOUCHERS ||
        !batch->count || batch->count > VOUCHER_BATCH_MAX_COUNT) {
        return 0;
    }

    write_uint(out, 1, 2);
    write_uint(out + 2, REQUEST_QUEUE_VOUCHERS, 2);
    memcpy(out + 4, batch->owner.b, KEY_SIZE);
    write_uint(out + 36, batch->count, 4);
    return VOUCHER_BATCH_HEADER_SIZE;
}

size_t marshal_inbox_request(uint8_t* out, const Request* request) {
    const InboxRequest* inbox = &request->data.inbox;
    bool update = request->kind == REQUEST_INBOX_SET_READ;
    if ((!update && request->kind != REQUEST_INBOX_GET &&
         request->kind != REQUEST_VOUCHER_INBOX_GET) ||
        (update && inbox->read != INBOX_UNREAD && inbox->read != INBOX_READ)) {
        return 0;
    }

    write_uint(out, 1, 2);
    write_uint(out + 2, request->kind, 2);
    memcpy(out + 4, inbox->owner.b, KEY_SIZE);
    uint8_t* tail = out + 4 + KEY_SIZE;
    if (update) {
        memcpy(tail, inbox->message_hash.b, HASH_SIZE);
        tail += HASH_SIZE;
        *tail++ = (uint8_t)inbox->read;
    } else {
        write_uint(tail, inbox->before_block_id, 8);
        tail += 8;
    }
    memcpy(tail, inbox->signature.b, SIGNATURE_SIZE);
    return update ? INBOX_SET_READ_REQUEST_SIZE : INBOX_GET_REQUEST_SIZE;
}

int parse_request(Request* out, const uint8_t* bytes, size_t size) {
    if (!out || !bytes || size < REQUEST_HEADER_SIZE || read_uint(bytes, 2) != 1) {
        return -1;
    }

    RequestKind kind = (RequestKind)read_uint(bytes + 2, 2);
    switch (kind) {
    case REQUEST_ACCOUNT: {
        if (size < 6) {
            return -1;
        }

        size_t n = read_uint(bytes + 4, 2);
        if (!n || n > ACCOUNT_USERNAME_MAX || size != 6 + n ||
            memchr(bytes + 6, 0, n)) {
            return -1;
        }

        memcpy(out->data.username, bytes + 6, n);
        out->data.username[n] = 0;
        break;
    }
    case REQUEST_BLOB_GET:
    case REQUEST_BLOB_PUT:
    case REQUEST_BLOB_DELETE: {
        size_t expected = kind == REQUEST_BLOB_GET ? BLOB_GET_REQUEST_SIZE
            : kind == REQUEST_BLOB_PUT ? BLOB_PUT_REQUEST_SIZE : BLOB_DELETE_REQUEST_SIZE;
        if (size != expected) {
            return -1;
        }

        // Clear fields absent from GET/DELETE so previous request data cannot leak through.
        BlobRequest blob = {0};
        memcpy(blob.owner.b, bytes + 4, KEY_SIZE);
        memcpy(blob.label.b, bytes + 36, HASH_SIZE);

        const uint8_t* tail = bytes + BLOB_GET_REQUEST_SIZE;
        if (kind == REQUEST_BLOB_PUT) {
            memcpy(blob.ciphertext_hash.b, tail, HASH_SIZE);
            tail += HASH_SIZE;
            blob.ciphertext_size = read_uint(tail, 8);
            if (!blob.ciphertext_size) {
                return -1;
            }
            tail += 8;
        }
        if (kind != REQUEST_BLOB_GET) {
            memcpy(blob.signature.b, tail, SIGNATURE_SIZE);
        }

        out->data.blob = blob;
        break;
    }
    case REQUEST_NEW_PERMISSIONS:
    case REQUEST_PUBLISH_VOUCHERS:
    case REQUEST_REVOKE_PERMISSIONS:
    case REQUEST_FETCH_PACKAGES: {
        size_t expiry_size = kind == REQUEST_PUBLISH_VOUCHERS ? 8 : 0;
        if (size < HASH_BATCH_REQUEST_BASE_SIZE + expiry_size) {
            return -1;
        }

        uint32_t count = read_uint(bytes + 36, 4);
        if (kind == REQUEST_FETCH_PACKAGES && (!count || count > PACKAGE_FETCH_MAX_COUNT)) {
            return -1;
        }

        size_t payload_size = size - HASH_BATCH_REQUEST_BASE_SIZE - expiry_size;
        HashBatch* batch = &out->data.hash_batch;
        if (payload_size % HASH_SIZE || payload_size / HASH_SIZE != count ||
            count > batch->capacity || (count && !batch->hashes)) {
            return -1;
        }

        const uint8_t* hashes = bytes + HASH_BATCH_HEADER_SIZE + expiry_size;
        if (count) {
            memcpy(batch->hashes, hashes, payload_size);
        }
        batch->expires = expiry_size
            ? read_uint(bytes + HASH_BATCH_HEADER_SIZE, expiry_size) : 0;
        memcpy(batch->owner.b, bytes + 4, KEY_SIZE);
        memcpy(batch->signature.b, hashes + payload_size, SIGNATURE_SIZE);
        batch->count = count;
        break;
    }
    case REQUEST_QUEUE_VOUCHERS: {
        if (size != VOUCHER_BATCH_HEADER_SIZE) {
            return -1;
        }

        uint32_t count = read_uint(bytes + 36, 4);
        if (!count || count > VOUCHER_BATCH_MAX_COUNT) {
            return -1;
        }

        memcpy(out->data.voucher_batch.owner.b, bytes + 4, KEY_SIZE);
        out->data.voucher_batch.count = count;
        break;
    }
    case REQUEST_INBOX_GET:
    case REQUEST_VOUCHER_INBOX_GET:
    case REQUEST_INBOX_SET_READ: {
        bool update = kind == REQUEST_INBOX_SET_READ;
        if (size != (update ? INBOX_SET_READ_REQUEST_SIZE : INBOX_GET_REQUEST_SIZE)) {
            return -1;
        }

        InboxRequest inbox = {0}; // GET clears fields absent from its wire format.
        memcpy(inbox.owner.b, bytes + 4, KEY_SIZE);
        const uint8_t* tail = bytes + 4 + KEY_SIZE;
        if (update) {
            memcpy(inbox.message_hash.b, tail, HASH_SIZE);
            tail += HASH_SIZE;
            if (*tail != INBOX_UNREAD && *tail != INBOX_READ) {
                return -1;
            }
            inbox.read = (InboxReadState)*tail++;
        } else {
            inbox.before_block_id = read_uint(tail, 8);
            tail += 8;
        }
        memcpy(inbox.signature.b, tail, SIGNATURE_SIZE);
        out->data.inbox = inbox;
        break;
    }
    default:
        return -1;
    }

    out->kind = kind;
    return 0;
}

void marshal_account_response_metadata(
    uint8_t out[ACCOUNT_RESPONSE_METADATA_SIZE],
    const AccountResponseMetadata* metadata
) {
    write_uint(out, 1, 2);
    write_uint(out + 2, REQUEST_ACCOUNT, 2);
    memcpy(out + 4, metadata->account.b, KEY_SIZE);
    memcpy(out + 36, metadata->hash.b, HASH_SIZE);
    write_uint(out + 68, metadata->size, 4);
}

int parse_account_response_metadata(
    AccountResponseMetadata* out,
    const uint8_t* bytes,
    size_t size
) {
    if (!out || !bytes || size != ACCOUNT_RESPONSE_METADATA_SIZE ||
        read_uint(bytes, 2) != 1 || read_uint(bytes + 2, 2) != REQUEST_ACCOUNT ||
        read_uint(bytes + 68, 4) == 0) {
        return -1;
    }

    memcpy(out->account.b, bytes + 4, KEY_SIZE);
    memcpy(out->hash.b, bytes + 36, HASH_SIZE);

    out->size = read_uint(bytes + 68, 4);

    return 0;
}

size_t marshal_blob_get_response(
    uint8_t out[BLOB_GET_RESPONSE_SIZE], BlobGetStatus status
) {
    if (!out || (status != BLOB_GET_NOT_FOUND && status != BLOB_GET_PENDING)) {
        return 0;
    }

    write_uint(out, 1, 2);
    write_uint(out + 2, REQUEST_BLOB_GET, 2);
    write_uint(out + 4, status, 2);
    return BLOB_GET_RESPONSE_SIZE;
}

int parse_blob_get_response(BlobGetStatus* status, const uint8_t* bytes, size_t size) {
    if (!status || !bytes || size != BLOB_GET_RESPONSE_SIZE ||
        read_uint(bytes, 2) != 1 || read_uint(bytes + 2, 2) != REQUEST_BLOB_GET) {
        return -1;
    }

    uint16_t value = read_uint(bytes + 4, 2);
    if (value != BLOB_GET_NOT_FOUND && value != BLOB_GET_PENDING) {
        return -1;
    }
    *status = (BlobGetStatus)value;
    return 0;
}

size_t marshal_blob_put_response(
    uint8_t out[BLOB_PUT_RESPONSE_SIZE], BlobPutStatus status
) {
    if (!out || (status != BLOB_PUT_STORED && status != BLOB_PUT_REJECTED)) {
        return 0;
    }

    // The prefix identifies this reply; the last two bytes report storage outcome.
    write_uint(out, 1, 2);
    write_uint(out + 2, REQUEST_BLOB_PUT, 2);
    write_uint(out + 4, status, 2);
    return BLOB_PUT_RESPONSE_SIZE;
}

int parse_blob_put_response(BlobPutStatus* status, const uint8_t* bytes, size_t size) {
    if (!status || !bytes || size != BLOB_PUT_RESPONSE_SIZE ||
        read_uint(bytes, 2) != 1 || read_uint(bytes + 2, 2) != REQUEST_BLOB_PUT) {
        return -1;
    }

    uint16_t value = read_uint(bytes + 4, 2);
    if (value != BLOB_PUT_STORED && value != BLOB_PUT_REJECTED) {
        return -1;
    }
    *status = (BlobPutStatus)value;
    return 0;
}

size_t marshal_hash_batch_response(
    uint8_t out[HASH_BATCH_RESPONSE_SIZE], RequestKind kind, HashBatchStatus status
) {
    if (!out || (kind != REQUEST_NEW_PERMISSIONS && kind != REQUEST_REVOKE_PERMISSIONS &&
        kind != REQUEST_PUBLISH_VOUCHERS) ||
        (status != HASH_BATCH_APPLIED && status != HASH_BATCH_REJECTED)) {
        return 0;
    }
    write_uint(out, 1, 2);
    write_uint(out + 2, kind, 2);
    write_uint(out + 4, status, 2);
    return HASH_BATCH_RESPONSE_SIZE;
}

int parse_hash_batch_response(
    HashBatchStatus* status, RequestKind expected, const uint8_t* bytes, size_t size
) {
    if (!status || !bytes || size != HASH_BATCH_RESPONSE_SIZE ||
        (expected != REQUEST_NEW_PERMISSIONS && expected != REQUEST_REVOKE_PERMISSIONS &&
         expected != REQUEST_PUBLISH_VOUCHERS) ||
        read_uint(bytes, 2) != 1 || read_uint(bytes + 2, 2) != expected) {
        return -1;
    }
    uint16_t value = read_uint(bytes + 4, 2);
    if (value != HASH_BATCH_APPLIED && value != HASH_BATCH_REJECTED) {
        return -1;
    }
    *status = (HashBatchStatus)value;
    return 0;
}

size_t marshal_package_fetch_initial(uint8_t* out, const PackageFetchResponse* response) {
    if (!out || !response || response->count > PACKAGE_FETCH_MAX_COUNT ||
        (response->status != PACKAGE_FETCH_BATCH_ACCEPTED &&
         response->status != PACKAGE_FETCH_BATCH_DENIED) ||
        (response->status == PACKAGE_FETCH_BATCH_ACCEPTED && !response->count) ||
        (response->status == PACKAGE_FETCH_BATCH_DENIED && response->count)) {
        return 0;
    }
    // Validate all items before writing any bytes, so a malformed final item cannot publish a partial reply.
    for (uint32_t i = 0; i < response->count; i++) {
        if ((unsigned)response->items[i] > PACKAGE_FETCH_DENIED) {
            return 0;
        }
    }

    write_uint(out, 1, 2);
    write_uint(out + 2, REQUEST_FETCH_PACKAGES, 2);
    write_uint(out + 4, response->status, 2);
    write_uint(out + 6, response->count, 4);
    for (uint32_t i = 0; i < response->count; i++) {
        write_uint(out + PACKAGE_FETCH_INITIAL_HEADER_SIZE + 2 * i, response->items[i], 2);
    }
    return PACKAGE_FETCH_INITIAL_HEADER_SIZE + 2 * response->count;
}

int parse_package_fetch_initial(
    PackageFetchResponse* out, uint32_t expected_count, const uint8_t* bytes, size_t size
) {
    if (!out || !bytes || !expected_count || expected_count > PACKAGE_FETCH_MAX_COUNT ||
        size < PACKAGE_FETCH_INITIAL_HEADER_SIZE || read_uint(bytes, 2) != 1 ||
        read_uint(bytes + 2, 2) != REQUEST_FETCH_PACKAGES) {
        return -1;
    }
    uint16_t status = read_uint(bytes + 4, 2);
    uint32_t count = read_uint(bytes + 6, 4);
    if (count > PACKAGE_FETCH_MAX_COUNT ||
        size != PACKAGE_FETCH_INITIAL_HEADER_SIZE + 2 * count ||
        (status != PACKAGE_FETCH_BATCH_ACCEPTED && status != PACKAGE_FETCH_BATCH_DENIED) ||
        (status == PACKAGE_FETCH_BATCH_ACCEPTED && count != expected_count) ||
        (status == PACKAGE_FETCH_BATCH_DENIED && count)) {
        return -1;
    }

    // Small bounded metadata stays caller-owned; unused slots are cleared on successful parsing.
    PackageFetchResponse response = {.status = (PackageFetchBatchStatus)status, .count = count};
    for (uint32_t i = 0; i < count; i++) {
        uint16_t value = read_uint(bytes + PACKAGE_FETCH_INITIAL_HEADER_SIZE + 2 * i, 2);
        if (value > PACKAGE_FETCH_DENIED) {
            return -1;
        }
        response.items[i] = (PackageFetchItemStatus)value;
    }
    *out = response;
    return 0;
}

size_t marshal_package_fetch_completion(uint8_t* out, const PackageFetchCompletion* completion) {
    if (!out || !completion || completion->index >= PACKAGE_FETCH_MAX_COUNT ||
        (completion->status != PACKAGE_FETCH_STORED && completion->status != PACKAGE_FETCH_FAILED)) {
        return 0;
    }

    write_uint(out, completion->index, 2);
    write_uint(out + 2, completion->status, 2);
    return PACKAGE_FETCH_COMPLETION_SIZE;
}

int parse_package_fetch_completion(
    PackageFetchCompletion* out, const PackageFetchResponse* progress,
    const uint8_t* bytes, size_t size
) {
    if (!out || !progress || !bytes || size != PACKAGE_FETCH_COMPLETION_SIZE ||
        progress->status != PACKAGE_FETCH_BATCH_ACCEPTED ||
        !progress->count || progress->count > PACKAGE_FETCH_MAX_COUNT) {
        return -1;
    }
    uint16_t index = read_uint(bytes, 2);
    uint16_t status = read_uint(bytes + 2, 2);
    if (index >= progress->count || progress->items[index] != PACKAGE_FETCH_PENDING ||
        (status != PACKAGE_FETCH_STORED && status != PACKAGE_FETCH_FAILED)) {
        return -1;
    }

    *out = (PackageFetchCompletion){.index = index, .status = (PackageFetchItemStatus)status};
    return 0;
}

size_t marshal_voucher_batch_response(
    uint8_t out[VOUCHER_BATCH_RESPONSE_SIZE], VoucherBatchStatus status
) {
    if (!out || (status != VOUCHER_BATCH_QUEUED && status != VOUCHER_BATCH_DENIED &&
        status != VOUCHER_BATCH_OUTBOX_FULL)) {
        return 0;
    }

    write_uint(out, 1, 2);
    write_uint(out + 2, REQUEST_QUEUE_VOUCHERS, 2);
    write_uint(out + 4, status, 2);
    return VOUCHER_BATCH_RESPONSE_SIZE;
}

int parse_voucher_batch_response(
    VoucherBatchStatus* status, const uint8_t* bytes, size_t size
) {
    if (!status || !bytes || size != VOUCHER_BATCH_RESPONSE_SIZE ||
        read_uint(bytes, 2) != 1 || read_uint(bytes + 2, 2) != REQUEST_QUEUE_VOUCHERS) {
        return -1;
    }

    uint16_t value = read_uint(bytes + 4, 2);
    if (value != VOUCHER_BATCH_QUEUED && value != VOUCHER_BATCH_DENIED &&
        value != VOUCHER_BATCH_OUTBOX_FULL) {
        return -1;
    }
    *status = (VoucherBatchStatus)value;
    return 0;
}

size_t marshal_inbox_response(uint8_t* out, RequestKind kind, const InboxResponse* response) {
    if (!out || !response ||
        (kind != REQUEST_INBOX_GET && kind != REQUEST_VOUCHER_INBOX_GET &&
         kind != REQUEST_INBOX_SET_READ) ||
        (response->status != INBOX_RESPONSE_OK && response->status != INBOX_RESPONSE_DENIED) ||
        ((response->page_size || response->has_older) &&
         (kind == REQUEST_INBOX_SET_READ || response->status != INBOX_RESPONSE_OK)) ||
        (!response->page_size && response->has_older)) {
        return 0;
    }

    write_uint(out, 1, 2);
    write_uint(out + 2, kind, 2);
    write_uint(out + 4, response->status, 2);
    if (kind != REQUEST_INBOX_SET_READ) {
        write_uint(out + 6, response->page_size, 8);
        out[14] = response->has_older ? 1 : 0;
        return INBOX_GET_RESPONSE_SIZE;
    }
    return INBOX_SET_READ_RESPONSE_SIZE;
}

int parse_inbox_response(
    InboxResponse* out, RequestKind expected, const uint8_t* bytes, size_t size
) {
    size_t expected_size = expected == REQUEST_INBOX_SET_READ
        ? INBOX_SET_READ_RESPONSE_SIZE : INBOX_GET_RESPONSE_SIZE;
    if (!out || !bytes ||
        (expected != REQUEST_INBOX_GET && expected != REQUEST_VOUCHER_INBOX_GET &&
         expected != REQUEST_INBOX_SET_READ) ||
        size != expected_size ||
        read_uint(bytes, 2) != 1 || read_uint(bytes + 2, 2) != expected) {
        return -1;
    }

    uint16_t status = read_uint(bytes + 4, 2);
    if (status != INBOX_RESPONSE_OK && status != INBOX_RESPONSE_DENIED) {
        return -1;
    }
    InboxResponse response = {.status = (InboxResponseStatus)status};
    if (expected != REQUEST_INBOX_SET_READ) {
        response.page_size = read_uint(bytes + 6, 8);
        if (bytes[14] > 1) {
            return -1;
        }
        response.has_older = bytes[14] != 0;
        if ((status == INBOX_RESPONSE_DENIED && (response.page_size || response.has_older)) ||
            (!response.page_size && response.has_older)) {
            return -1;
        }
    }
    *out = response;
    return 0;
}
