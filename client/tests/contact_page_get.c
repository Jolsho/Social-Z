/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "response_test.h"
#include "client.h"
#include "contacts/contact_page_requests.h"
#include "contacts/contact_page_codec.h"
#include "crypto/encrypted_blob.h"
#include "sz_common/hash.h"
#include <stdlib.h>

static const Key owner = {{4}};
static const Key key = {{7}};
static Buffer* pending;
static HashT requested_label;

int request_begin(struct Client* cli, ContextID id) {
    (void)cli;
    (void)id;
    return CLIENT_OK;
}

int request_write(struct Client* cli, ContextID id, Buffer* buffer) {
    assert(!pending && buffer == &cli->net.send_buffers[id]);
    Request request;
    assert(parse_request(&request, buffer->b, buffer->size) == 0);
    assert(request.kind == REQUEST_BLOB_GET);
    assert(memcmp(request.data.blob.owner.b, owner.b, KEY_SIZE) == 0);
    requested_label = request.data.blob.label;
    pending = buffer;
    return CLIENT_OK;
}

int request_end(struct Client* cli, ContextID id) {
    (void)cli;
    (void)id;
    return CLIENT_OK;
}

void request_abort(struct Client* cli, ContextID id) {
    (void)cli;
    (void)id;
}

static struct Client* setup(void) {
    struct Client* cli = init_client(0);
    assert(cli);
    cli->keys.pub = owner;
    cli->account.data_key = key;
    cli->logged_in = true;
    return cli;
}

static Buffer encrypted_contacts(uint64_t page_number, uint32_t hashes, bool malformed) {
    Contact contact = {
        .public_key = {{3}}, .page_number = page_number,
        .name = "Alice", .name_size = 5,
        .received_permission = {.giver = {{3}}, .recipient = owner, .kind = PERMISSION_CONTACT},
        .issued_feed_permission_count = hashes,
    };
    contact.issued_feed_permission_hashes = calloc(hashes ? hashes : 1, sizeof(HashT));
    assert(contact.issued_feed_permission_hashes);
    ContactList list = {.contacts = &contact, .size = 1};
    size_t capacity = CONTACT_PAGE_HEADER_SIZE + 207 + 5 + (size_t)hashes * HASH_SIZE;
    uint8_t* plaintext = malloc(capacity);
    assert(plaintext);
    size_t size;
    assert(marshal_contact_page(plaintext, capacity, &size, &list, page_number, NULL) == 0);
    if (malformed) {
        plaintext[1] = 99;
    }
    Buffer wire = {.cap = (uint32_t)encrypted_blob_size(size)};
    wire.b = malloc(wire.cap);
    uint8_t* scratch = malloc(CRYPT_RECORD_MAX + ENCRYPTED_CHUNK_OVERHEAD);
    assert(wire.b && scratch);
    BlobCrypt crypt = {0};
    assert(encrypt_blob_header(&crypt, wire.b, &key) == 0);
    wire.size = ENCRYPTED_BLOB_HEADER_SIZE;
    for (size_t offset = 0; offset < size;) {
        size_t take = size - offset;
        if (take > CRYPT_RECORD_MAX) {
            take = CRYPT_RECORD_MAX;
        }
        memcpy(scratch, plaintext + offset, take);
        Buffer chunk = {scratch, CRYPT_RECORD_MAX + ENCRYPTED_CHUNK_OVERHEAD, (uint32_t)take};
        offset += take;
        assert(encrypt_blob_chunk(&crypt, &chunk, offset == size) == 0);
        memcpy(wire.b + wire.size, chunk.b, chunk.size);
        wire.size += chunk.size;
    }
    assert(wire.size == wire.cap);
    free(plaintext);
    free(scratch);
    free(contact.issued_feed_permission_hashes);
    return wire;
}

static HashT ciphertext_hash(const Buffer* wire) {
    Hasher hasher = new_hasher();
    hash_update(&hasher, wire->b, wire->size);
    return hash_finalize(&hasher);
}

static int deliver_slice(
    struct Client* cli, ContextID id, const Buffer* wire, const HashT* hash,
    size_t offset, size_t take
) {
    uint8_t* bytes = malloc(HASH_SIZE + 8 + take);
    assert(bytes);
    memcpy(bytes, hash->b, HASH_SIZE);
    size_t prefix = HASH_SIZE;
    if (!offset) {
        uint64_t total = wire->size;
        memcpy(bytes + prefix, &total, 8);
        prefix += 8;
    }
    memcpy(bytes + prefix, wire->b + offset, take);
    int result = test_parse_response(cli, id, bytes, prefix + take);
    memset(bytes, 0xa5, prefix + take); // The operation must not borrow host input.
    free(bytes);
    return result;
}

static void finish_request(struct Client* cli, ContextID id) {
    assert(!cli->net.states[id].context);
    Buffer* returned = pending;
    pending = NULL;
    client_return_buffer(cli, returned);
    assert(cli->net.states[id].state == CON_DEAD);
}

static void successful_load(uint32_t hashes, size_t fragment) {
    struct Client* cli = setup();
    ContactList destination = {0};
    ContextID id;
    assert(contact_page_get(cli, 7, &destination, &id) == CLIENT_OK);
    // Independent label calculation checks the prefix excludes NUL and the index is big-endian.
    Hasher hasher = new_hasher();
    hash_update(&hasher, (const uint8_t*)"sz/contact-page", 15);
    uint8_t index[8] = {0, 0, 0, 0, 0, 0, 0, 7};
    hash_update(&hasher, index, sizeof(index));
    HashT label = hash_finalize(&hasher);
    assert(hash_is_equal(&label, &requested_label));

    Buffer wire = encrypted_contacts(7, hashes, false);
    HashT hash = ciphertext_hash(&wire);
    for (size_t offset = 0; offset < wire.size;) {
        size_t take = wire.size - offset;
        if (take > fragment) {
            take = fragment;
        }
        int result = deliver_slice(cli, id, &wire, &hash, offset, take);
        offset += take;
        assert(result == (offset == wire.size ? CLIENT_PARSE_DONE : CLIENT_OK));
        assert(destination.size == (offset == wire.size ? 1 : 0));
    }
    assert(strcmp(destination.contacts[0].name, "Alice") == 0);
    assert(destination.contacts[0].page_number == 7);
    assert(destination.contacts[0].issued_feed_permission_count == hashes);
    finish_request(cli, id);

    // A cached ciphertext can be decoded into another list without another complete response.
    ContactList cached = {0};
    assert(contact_page_get(cli, 7, &cached, &id) == CLIENT_OK);
    assert(test_parse_response(cli, id, hash.b, HASH_SIZE) == CLIENT_PARSE_DONE);
    assert(cached.size == 1);
    finish_request(cli, id);
    contact_list_destroy(&cached);

    // Loading the same contacts twice fails without changing the existing destination.
    Contact* original = destination.contacts;
    assert(contact_page_get(cli, 7, &destination, &id) == CLIENT_OK);
    assert(test_parse_response(cli, id, hash.b, HASH_SIZE) == CLIENT_ERR);
    assert(destination.contacts == original && destination.size == 1);
    finish_request(cli, id);
    contact_list_destroy(&destination);
    destroy_client(cli);
    free(wire.b);
}

static void failed_loads(void) {
    for (int failure = 0; failure < 7; failure++) {
        struct Client* cli = setup();
        ContactList destination = {0};
        ContextID id;
        Buffer wire = encrypted_contacts(7, 0, failure == 2);
        HashT hash = ciphertext_hash(&wire);
        if (failure == 1) {
            cli->account.data_key.b[0] ^= 1;
        }
        if (failure == 3) {
            hash.b[0] ^= 1;
        }
        assert(contact_page_get(cli, failure == 0 ? 8 : 7, &destination, &id) == CLIENT_OK);
        if (failure == 4) {
            uint8_t missing[BLOB_GET_RESPONSE_SIZE];
            marshal_blob_get_response(missing, BLOB_GET_NOT_FOUND);
            assert(test_parse_response(cli, id, missing, sizeof(missing)) == CLIENT_NOT_FOUND);
        } else if (failure == 5) {
            assert(deliver_slice(cli, id, &wire, &hash, 0, 1) == CLIENT_OK);
            assert(client_cancel_request(cli, id) == CLIENT_OK);
            assert(!cli->blob_store.table.size);
        } else if (failure == 6) {
            assert(client_request_failed(cli, id) == CLIENT_ERR);
        } else {
            assert(deliver_slice(cli, id, &wire, &hash, 0, wire.size) == CLIENT_ERR);
        }
        assert(destination.contacts == NULL && destination.size == 0);
        finish_request(cli, id);
        contact_list_destroy(&destination);
        destroy_client(cli);
        free(wire.b);
    }
}

int main(void) {
    successful_load(0, 1);
    successful_load(4096, 997); // Page exceeds 64 KiB and spans several authenticated chunks.
    failed_loads();
    return 0;
}
