/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "response_test.h"
#include "client.h"
#include "feed/feed_directory_requests.h"
#include "blob/blob_put.h"
#include "crypto/encrypted_blob.h"
#include "networking/context.h"
#include "sz_common/hash.h"
#include <sodium.h>
#include <stdlib.h>

static struct {
    Request request;
    Buffer* pending;
    uint8_t ciphertext[CRYPT_RECORD_MAX + 128];
    size_t received;
    bool header, ended, reject_begin;
} host;

int request_begin(struct Client* cli, ContextID id) {
    (void)cli;
    (void)id;
    return host.reject_begin ? CLIENT_ERR : CLIENT_OK;
}

int request_write(struct Client* cli, ContextID id, Buffer* buffer) {
    assert(!host.pending && buffer == &cli->net.send_buffers[id]);
    if (!host.header) {
        assert(parse_request(&host.request, buffer->b, buffer->size) == 0);
        HashT label;
        feed_directory_label(&label);
        assert(hash_is_equal(&label, &host.request.data.blob.label));
        assert(memcmp(host.request.data.blob.owner.b, cli->keys.pub.b, KEY_SIZE) == 0);
        if (host.request.kind == REQUEST_BLOB_PUT) {
            assert(verify_blob_request_signature(&host.request));
        } else {
            assert(host.request.kind == REQUEST_BLOB_GET);
        }
        host.header = true;
    } else {
        assert(host.received + buffer->size <= sizeof(host.ciphertext));
        memcpy(host.ciphertext + host.received, buffer->b, buffer->size);
        host.received += buffer->size;
    }

    host.pending = buffer;
    return CLIENT_OK;
}

int request_end(struct Client* cli, ContextID id) {
    (void)cli;
    (void)id;
    host.ended = true;
    return CLIENT_OK;
}

void request_abort(struct Client* cli, ContextID id) {
    (void)cli;
    (void)id;
}

static void return_buffer(struct Client* cli) {
    Buffer* buffer = host.pending;
    host.pending = NULL;
    client_return_buffer(cli, buffer);
}

static struct Client* setup(void) {
    memset(&host, 0, sizeof(host));
    struct Client* cli = init_client(0);
    assert(cli);
    uint8_t seed[32] = {9};
    assert(crypto_sign_seed_keypair(cli->keys.pub.b, cli->keys.priv.b, seed) == 0);
    cli->account.data_key = (Key){{0x42}};
    cli->logged_in = true;
    return cli;
}

static Buffer encrypt_directory(struct Client* cli, bool malformed, HashT* hash) {
    FeedDirectoryEntry entries[] = {
        {.id = {{1}}, .current_page_number = 7, .audience = FEED_AUDIENCE_ALL},
        {.id = {{2}}, .current_page_number = 3},
    };
    FeedDirectory directory = {.entries = entries, .size = 2};
    Buffer wire = {.cap = 512};
    wire.b = malloc(wire.cap);
    assert(wire.b);
    size_t size;
    assert(marshal_feed_directory(wire.b, wire.cap, &size, &directory) == FEED_DIRECTORY_OK);
    wire.size = (uint32_t)size;
    if (malformed) {
        wire.b[3] = 3; // Valid encryption around the wrong plaintext record kind.
    }
    assert(blob_encrypt_in_place(&wire, &cli->account.data_key, hash) == CLIENT_OK);
    return wire;
}

static int reply(
    struct Client* cli, ContextID id, const Buffer* wire,
    const HashT* hash, size_t offset, size_t length
) {
    uint8_t* bytes = malloc(HASH_SIZE + sizeof(uint64_t) + length);
    assert(bytes);
    memcpy(bytes, hash->b, HASH_SIZE);
    size_t prefix = HASH_SIZE;
    if (!offset) {
        uint64_t total = wire->size;
        memcpy(bytes + prefix, &total, sizeof(total));
        prefix += sizeof(total);
    }
    memcpy(bytes + prefix, wire->b + offset, length);
    int result = test_parse_response(cli, id, bytes, prefix + length);
    memset(bytes, 0xff, prefix + length);
    free(bytes);
    return result;
}

static void directory_download(void) {
    struct Client* cli = setup();
    HashT hash;
    Buffer wire = encrypt_directory(cli, false, &hash);
    FeedDirectory directory = {0};
    ContextID id;
    assert(feed_directory_get(cli, &directory, &id) == CLIENT_OK);

    // One-byte transport fragments split both the envelope and authenticated chunk fields.
    for (size_t offset = 0; offset < wire.size; offset++) {
        int result = reply(cli, id, &wire, &hash, offset, 1);
        assert(result == (offset + 1 == wire.size ? CLIENT_PARSE_DONE : CLIENT_OK));
        assert(directory.size == (offset + 1 == wire.size ? 2 : 0));
    }
    assert(directory.entries[0].current_page_number == 7);
    assert(directory.entries[1].audience == FEED_AUDIENCE_SELECTED);
    return_buffer(cli);

    // A cached ciphertext reply still decrypts and validates before replacing the directory.
    host.header = host.ended = false;
    assert(feed_directory_get(cli, &directory, &id) == CLIENT_OK);
    assert(test_parse_response(cli, id, hash.b, HASH_SIZE) == CLIENT_PARSE_DONE);
    assert(directory.size == 2);
    return_buffer(cli);
    feed_directory_destroy(&directory);
    free(wire.b);
    destroy_client(cli);
}

static void failed_downloads(void) {
    for (int failure = 0; failure < 5; failure++) {
        struct Client* cli = setup();
        HashT hash;
        Buffer wire = encrypt_directory(cli, failure == 1, &hash);
        FeedDirectory directory = {.entries = calloc(1, sizeof(FeedDirectoryEntry)), .size = 1};
        assert(directory.entries);
        FeedDirectoryEntry* original = directory.entries;
        ContextID id;
        if (failure == 0) {
            cli->account.data_key.b[0] ^= 1;
        } else if (failure == 2) {
            hash.b[0] ^= 1;
        }
        assert(feed_directory_get(cli, &directory, &id) == CLIENT_OK);

        if (failure < 3) {
            assert(reply(cli, id, &wire, &hash, 0, wire.size) == CLIENT_ERR);
        } else {
            assert(reply(cli, id, &wire, &hash, 0, 1) == CLIENT_OK);
            if (failure == 3) {
                assert(client_request_failed(cli, id) == CLIENT_ERR);
            } else {
                assert(client_cancel_request(cli, id) == CLIENT_OK);
            }
        }

        assert(directory.entries == original && directory.size == 1);
        assert(!cli->net.states[id].context);
        return_buffer(cli);
        feed_directory_destroy(&directory);
        free(wire.b);
        destroy_client(cli);
    }
}

static void directory_upload(bool rejected) {
    struct Client* cli = setup();
    FeedDirectoryEntry entry = {.id = {{3}}, .current_page_number = 9};
    FeedDirectory directory = {.entries = &entry, .size = 1};
    ContextID id;
    assert(feed_directory_put(cli, &directory, &id) == CLIENT_OK);
    entry.current_page_number = 99; // Queued upload must own the original snapshot.

    while (!host.ended) {
        client_poll(cli);
        if (host.pending && !host.ended) {
            return_buffer(cli);
        }
    }
    assert(host.received == host.request.data.blob.ciphertext_size);
    Hasher hasher = new_hasher();
    hash_update(&hasher, host.ciphertext, host.received);
    HashT hash = hash_finalize(&hasher);
    assert(hash_is_equal(&hash, &host.request.data.blob.ciphertext_hash));

    BlobCrypt crypt = {0};
    assert(decrypt_blob_header(
        &crypt, host.ciphertext, ENCRYPTED_BLOB_HEADER_SIZE, &cli->account.data_key
    ) == 0);
    Buffer plaintext = {
        .b = host.ciphertext + ENCRYPTED_BLOB_HEADER_SIZE,
        .size = (uint32_t)(host.received - ENCRYPTED_BLOB_HEADER_SIZE),
        .cap = sizeof(host.ciphertext) - ENCRYPTED_BLOB_HEADER_SIZE,
    };
    assert(decrypt_blob_chunk(&crypt, &plaintext, true) == 0);
    FeedDirectory parsed = {0};
    assert(parse_feed_directory(&parsed, plaintext.b, plaintext.size) == FEED_DIRECTORY_OK);
    assert(parsed.size == 1 && parsed.entries[0].current_page_number == 9);
    feed_directory_destroy(&parsed);

    uint8_t response[BLOB_PUT_RESPONSE_SIZE];
    marshal_blob_put_response(response, rejected ? BLOB_PUT_REJECTED : BLOB_PUT_STORED);
    assert(test_parse_response(cli, id, response, sizeof(response)) ==
        (rejected ? CLIENT_ERR : CLIENT_PARSE_DONE));
    if (host.pending) {
        return_buffer(cli);
    }
    destroy_client(cli);
}

static void rejected_requests(void) {
    struct Client* cli = setup();
    FeedDirectory directory = {0};
    ContextID id;
    cli->logged_in = false;
    assert(feed_directory_get(cli, &directory, &id) == CLIENT_ERR);
    assert(feed_directory_put(cli, &directory, &id) == CLIENT_ERR);

    cli->logged_in = true;
    assert(feed_directory_get(cli, &directory, &id) == CLIENT_OK);
    uint8_t oversized[HASH_SIZE + sizeof(uint64_t)] = {0};
    uint64_t size = encrypted_blob_size(CRYPT_RECORD_MAX) + 1;
    memcpy(oversized + HASH_SIZE, &size, sizeof(size));
    assert(test_parse_response(cli, id, oversized, sizeof(oversized)) == CLIENT_ERR);
    assert(!directory.entries && !directory.size);
    return_buffer(cli);

    host.header = host.ended = false;
    host.reject_begin = true;
    assert(feed_directory_get(cli, &directory, &id) == CLIENT_ERR);
    assert(!host.pending && !cli->net.states[id].context);
    directory.size = SIZE_MAX;
    assert(feed_directory_put(cli, &directory, &id) == CLIENT_ERR);
    destroy_client(cli);
}

int main(void) {
    HashT label;
    feed_directory_label(&label);
    static const uint8_t prefix[] = "sz/feed-directory";
    Hasher hasher = new_hasher();
    hash_update(&hasher, prefix, sizeof(prefix) - 1);
    HashT expected = hash_finalize(&hasher);
    assert(hash_is_equal(&label, &expected));

    directory_download();
    failed_downloads();
    directory_upload(false);
    directory_upload(true);
    rejected_requests();
    return 0;
}
