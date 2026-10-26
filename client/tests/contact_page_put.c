/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "response_test.h"
#include "client.h"
#include "contacts/contact_page_requests.h"
#include "contacts/contact_page_codec.h"
#include "blob/blob_put.h"
#include "crypto/encrypted_blob_reader.h"
#include "sz_common/hash.h"
#include <sodium.h>
#include <stdlib.h>

static struct {
    Request request;
    Buffer* pending;
    Buffer ciphertext;
    size_t begins;
    bool header, ended, reject_begin;
    int completion;
} host;

int request_begin(struct Client* cli, ContextID id) {
    (void)cli;
    (void)id;
    host.begins++;
    return host.reject_begin ? CLIENT_ERR : CLIENT_OK;
}

int request_write(struct Client* cli, ContextID id, Buffer* buffer) {
    assert(!host.pending);
    assert(buffer == &cli->net.send_buffers[id]);
    if (!host.header) {
        assert(parse_request(&host.request, buffer->b, buffer->size) == 0);
        assert(host.request.kind == REQUEST_BLOB_PUT);
        assert(verify_blob_request_signature(&host.request));
        assert(memcmp(host.request.data.blob.owner.b, cli->keys.pub.b, KEY_SIZE) == 0);
        HashT label;
        contact_page_label(&label, 7);
        assert(hash_is_equal(&label, &host.request.data.blob.label));
        host.ciphertext.cap = (uint32_t)host.request.data.blob.ciphertext_size;
        host.ciphertext.b = malloc(host.ciphertext.cap);
        assert(host.ciphertext.b);
        host.header = true;
    } else {
        assert(buffer->size <= host.ciphertext.cap - host.ciphertext.size);
        memcpy(host.ciphertext.b + host.ciphertext.size, buffer->b, buffer->size);
        host.ciphertext.size += buffer->size;
    }
    host.pending = buffer;
    return CLIENT_OK;
}

int request_end(struct Client* cli, ContextID id) {
    (void)cli;
    (void)id;
    assert(host.ciphertext.size == host.ciphertext.cap);
    Hasher hasher = new_hasher();
    hash_update(&hasher, host.ciphertext.b, host.ciphertext.size);
    HashT hash = hash_finalize(&hasher);
    assert(hash_is_equal(&hash, &host.request.data.blob.ciphertext_hash));
    host.ended = true;
    return CLIENT_OK;
}

void request_abort(struct Client* cli, ContextID id) {
    (void)cli;
    (void)id;
}

static void upload_complete(struct Client* cli, ContextID id, int result, void* context) {
    (void)cli;
    (void)id;
    assert(context == &host);
    assert(host.completion == 0);
    host.completion = result;
}

static void return_pending(struct Client* cli) {
    if (host.pending) {
        Buffer* returned = host.pending;
        host.pending = NULL;
        client_return_buffer(cli, returned);
    }
}

static uint8_t* decrypt_snapshot(const Buffer* ciphertext, const Key* key, size_t* size) {
    EncryptedBlobReader reader = {.remaining = ciphertext->size};
    uint8_t* plaintext = malloc(ciphertext->size);
    Buffer scratch = {.cap = CRYPT_RECORD_MAX + ENCRYPTED_CHUNK_OVERHEAD};
    scratch.b = malloc(scratch.cap);
    assert(plaintext && scratch.b);
    *size = 0;
    for (size_t offset = 0; offset < ciphertext->size;) {
        size_t consumed;
        int result = parse_encrypted_blob(
            &reader, key, &scratch, ciphertext->b + offset,
            ciphertext->size - offset, &consumed
        );
        assert(result == ENCRYPTED_BLOB_CHUNK || result == ENCRYPTED_BLOB_DONE);
        offset += consumed;
        memcpy(plaintext + *size, scratch.b, scratch.size);
        *size += scratch.size;
    }
    assert(finish_encrypted_blob(&reader) == ENCRYPTED_BLOB_DONE);
    free(scratch.b);
    return plaintext;
}

static void in_place_boundaries(void) {
    const size_t sizes[] = {1, CRYPT_RECORD_MAX - 1, CRYPT_RECORD_MAX,
        CRYPT_RECORD_MAX + 1, 2 * CRYPT_RECORD_MAX, 2 * CRYPT_RECORD_MAX + 1};
    Key key = {{9}};
    for (size_t i = 0; i < sizeof(sizes) / sizeof(sizes[0]); i++) {
        size_t capacity = encrypted_blob_size(sizes[i]);
        Buffer buffer = {.b = malloc(capacity + 1), .cap = (uint32_t)capacity,
                         .size = (uint32_t)sizes[i]};
        assert(buffer.b);
        for (size_t j = 0; j < sizes[i]; j++) {
            buffer.b[j] = (uint8_t)(j * 17);
        }
        buffer.b[capacity] = 0xa5;
        HashT hash;
        assert(blob_encrypt_in_place(&buffer, &key, &hash) == CLIENT_OK);
        assert(buffer.size == capacity && buffer.b[capacity] == 0xa5);
        size_t decoded_size;
        uint8_t* decoded = decrypt_snapshot(&buffer, &key, &decoded_size);
        assert(decoded_size == sizes[i]);
        for (size_t j = 0; j < decoded_size; j++) {
            assert(decoded[j] == (uint8_t)(j * 17));
        }
        free(decoded);
        free(buffer.b);
    }
}

static void page_upload(uint32_t hashes, int failure, bool exhaust_pool) {
    memset(&host, 0, sizeof(host));
    struct Client* cli = init_client(0);
    assert(cli);
    uint8_t seed[32] = {1};
    assert(crypto_sign_seed_keypair(cli->keys.pub.b, cli->keys.priv.b, seed) == 0);
    cli->logged_in = true;
    cli->account.data_key = (Key){{9}};
    char name[] = "Jane";
    Contact contacts[2] = {
        {.public_key = {{3}}, .page_number = 7, .name = name, .name_size = 4,
         .received_permission = {.giver = {{3}}, .recipient = cli->keys.pub,
                                 .kind = PERMISSION_CONTACT},
         .issued_feed_permission_count = hashes},
        {.page_number = 8}, // Not a member of the saved page; no entry needs encoding.
    };
    contacts[0].issued_feed_permission_hashes = calloc(hashes ? hashes : 1, sizeof(HashT));
    assert(contacts[0].issued_feed_permission_hashes);
    ContactList list = {.contacts = contacts, .size = 2};
    size_t expected = contact_page_size(&list, 7, NULL);
    if (failure == 3) {
        contacts[0].name_size = 65;
        ContextID unused;
        assert(contact_page_put(cli, 7, &list, NULL, &unused) == CLIENT_ERR);
        assert(!host.begins);
    } else {
        host.reject_begin = failure == 1;
        ContextID id;
        Buffer loans[1344];
        size_t loan_count = 0;
        if (exhaust_pool) {
            // Force heap fallback for the snapshot, then restore buffers for networking.
            for (;;) {
                size_t capacity = 1;
                uint8_t* bytes = buffer_pool_pop(&cli->pool, &capacity);
                if (!bytes) {
                    break;
                }
                assert(loan_count < sizeof(loans) / sizeof(loans[0]));
                loans[loan_count++] = (Buffer){bytes, (uint32_t)capacity, 0};
            }
        }
        size_t available[BUFFER_BUCKETS];
        for (size_t i = 0; i < BUFFER_BUCKETS; i++) {
            available[i] = cli->pool.buckets[i].available;
        }
        assert(contact_page_put(cli, 7, &list, NULL, &id) == CLIENT_OK);
        for (size_t i = 0; i < BUFFER_BUCKETS; i++) {
            size_t used = !exhaust_pool && !hashes && i == 1 ? 1 : 0;
            assert(cli->pool.buckets[i].available == available[i] - used);
        }
        for (size_t i = 0; i < loan_count; i++) {
            assert(buffer_pool_push(&cli->pool, loans[i].b, loans[i].cap) == 0);
        }
        blob_put_on_complete(cli, id, upload_complete, &host);
        assert(!host.begins);
        // The upload owns an independent snapshot before returning to its caller.
        name[0] = 'X';
        contacts[0].received_permission.signature.b[0] = 99;
        for (size_t step = 0; step < 20 && !host.ended && !host.completion; step++) {
            client_poll(cli);
            if (failure == 2 && host.pending) {
                assert(client_cancel_request(cli, id) == CLIENT_OK);
            }
            return_pending(cli);
        }
        if (failure == 1 || failure == 2) {
            assert(host.completion == CLIENT_ERR);
        } else {
            assert(host.ended);
            assert(host.ciphertext.size == encrypted_blob_size(expected));
            size_t plaintext_size;
            uint8_t* plaintext = decrypt_snapshot(&host.ciphertext, &cli->account.data_key,
                                                  &plaintext_size);
            ContactList decoded = {0};
            uint64_t number;
            assert(parse_contact_page(&decoded, &number, plaintext, plaintext_size,
                                      &cli->keys.pub) == 0);
            assert(number == 7 && decoded.size == 1);
            assert(strcmp(decoded.contacts[0].name, "Jane") == 0);
            assert(decoded.contacts[0].received_permission.signature.b[0] == 0);
            assert(decoded.contacts[0].issued_feed_permission_count == hashes);
            contact_list_destroy(&decoded);
            free(plaintext);
            uint8_t response[BLOB_PUT_RESPONSE_SIZE];
            marshal_blob_put_response(response, failure == 4 ? BLOB_PUT_REJECTED : BLOB_PUT_STORED);
            int expected_result = failure == 4 ? CLIENT_ERR : CLIENT_PARSE_DONE;
            assert(test_parse_response(cli, id, response, sizeof(response)) == expected_result);
            assert(host.completion == expected_result);
        }
        assert(cli->net.states[id].state == CON_DEAD);
        for (size_t i = 0; i < BUFFER_BUCKETS; i++) {
            assert(cli->pool.buckets[i].available == cli->pool.buckets[i].capacity);
        }
    }
    free(contacts[0].issued_feed_permission_hashes);
    free(host.ciphertext.b);
    destroy_client(cli);
}

static void save_contact(int failure) {
    memset(&host, 0, sizeof(host));
    struct Client* cli = init_client(0);
    assert(cli);
    uint8_t seed[32] = {1};
    assert(crypto_sign_seed_keypair(cli->keys.pub.b, cli->keys.priv.b, seed) == 0);
    cli->logged_in = true;
    cli->account.data_key = (Key){{9}};
    cli->contacts.contacts = calloc(2, sizeof(Contact));
    assert(cli->contacts.contacts);
    cli->contacts.size = 2;
    for (size_t i = 0; i < 2; i++) {
        Contact* contact = &cli->contacts.contacts[i];
        contact->public_key.b[0] = (uint8_t)(3 + i);
        contact->page_number = 7;
        contact->received_permission = (Perm){.giver = contact->public_key,
            .recipient = cli->keys.pub, .kind = PERMISSION_CONTACT};
        contact->name = malloc(5);
        assert(contact->name);
        memcpy(contact->name, i == 0 ? "Jane" : "Dave", 5);
        contact->name_size = 4;
    }
    Contact* live = contact_list_find_by_key(&cli->contacts, &cli->contacts.contacts[0].public_key);
    char* original_name = live->name;
    char name[] = "Jill";
    HashT hashes[2] = {{{1}}, {{2}}};
    Contact draft = *live;
    draft.name = name;
    draft.page_number = 99; // Saving an update preserves the original page rather than moving it.
    draft.issued_feed_permission_hashes = hashes;
    draft.issued_feed_permission_count = 2;
    ContextID id;
    if (failure >= 4) {
        if (failure == 4) {
            draft.name_size = 65;
        } else if (failure == 5) {
            draft.received_permission.giver.b[0] = 99;
        }
        assert(contact_save(cli, failure == 6 ? live : &draft,
                            upload_complete, &host, &id) == CLIENT_ERR);
        assert(!host.begins && !host.completion);
    } else {
        host.reject_begin = failure == 3;
        assert(contact_save(cli, &draft, upload_complete, &host, &id) == CLIENT_OK);
        assert(live->name == original_name && live->issued_feed_permission_count == 0);
        assert(!host.begins);
        name[0] = 'X';
        hashes[0].b[0] = 99;
        for (size_t step = 0; step < 20 && !host.ended && !host.completion; step++) {
            client_poll(cli);
            if (failure == 2 && host.pending) {
                assert(client_cancel_request(cli, id) == CLIENT_OK);
            }
            return_pending(cli);
        }
        assert(live->name == original_name && strcmp(live->name, "Jane") == 0);
        if (failure == 0 || failure == 1) {
            size_t size;
            uint8_t* plaintext = decrypt_snapshot(&host.ciphertext, &cli->account.data_key, &size);
            ContactList decoded = {0};
            uint64_t number;
            assert(parse_contact_page(&decoded, &number, plaintext, size, &cli->keys.pub) == 0);
            assert(number == 7 && decoded.size == 2);
            assert(strcmp(decoded.contacts[0].name, "Jill") == 0);
            assert(strcmp(decoded.contacts[1].name, "Dave") == 0);
            assert(decoded.contacts[0].issued_feed_permission_hashes[0].b[0] == 1);
            contact_list_destroy(&decoded);
            free(plaintext);
            uint8_t response[BLOB_PUT_RESPONSE_SIZE];
            marshal_blob_put_response(response, failure ? BLOB_PUT_REJECTED : BLOB_PUT_STORED);
            int expected = failure ? CLIENT_ERR : CLIENT_PARSE_DONE;
            assert(test_parse_response(cli, id, response, sizeof(response)) == expected);
        }
        assert(host.completion == (failure ? CLIENT_ERR : CLIENT_PARSE_DONE));
        assert(cli->net.states[id].state == CON_DEAD);
    }
    assert(strcmp(live->name, failure ? "Jane" : "Jill") == 0);
    assert(live->page_number == 7);
    if (!failure) {
        assert(live->issued_feed_permission_count == 2);
        assert(live->issued_feed_permission_hashes[0].b[0] == 1);
    }
    assert(strcmp(cli->contacts.contacts[1].name, "Dave") == 0);
    free(host.ciphertext.b);
    destroy_client(cli);
}

int main(void) {
    for (int failure = 0; failure < 7; failure++) {
        save_contact(failure);
    }
    in_place_boundaries();
    page_upload(0, 0, false);
    page_upload(0, 0, true);
    page_upload(4096, 0, false);
    for (int failure = 1; failure <= 4; failure++) {
        page_upload(0, failure, false);
    }
    return 0;
}
