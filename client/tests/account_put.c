/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "client.h"
#include "account/account_put.h"
#include "blob/blob_put.h"
#include "networking/context.h"
#include "sz_common/hash.h"
#include <assert.h>
#include <sodium.h>

static AccountHeader original;
static KeyPair identity;
static uint8_t envelope[ENCRYPTED_ACCOUNT_HEADER_SIZE];
static const uint8_t password[] = "test password";
static HashT label;
static struct {
    Request request;
    Buffer* held;
    uint8_t bytes[ENCRYPTED_ACCOUNT_HEADER_SIZE];
    size_t writes, callbacks;
    int failure, result;
    bool immediate;
} host;

static void upload_complete_callback(struct Client* cli, ContextID id, int result, void* context) {
    assert(context == &host && cli->net.states[id].state == CON_CLOSING);
    host.callbacks++;
    host.result = result;
    // This low-level operation never installs the proposed account fields itself.
    assert(memcmp(&cli->account, &original, sizeof(original)) == 0);
}

int request_begin(struct Client* cli, ContextID id) {
    (void)cli;
    (void)id;
    return host.failure == 1 ? CLIENT_ERR : CLIENT_OK;
}

int request_write(struct Client* cli, ContextID id, Buffer* buffer) {
    assert(!host.held);
    host.writes++;
    if (host.failure == 2) {
        return CLIENT_ERR;
    }
    if (host.writes == 1) {
        assert(parse_request(&host.request, buffer->b, buffer->size) == 0);
        assert(host.request.kind == REQUEST_BLOB_PUT);
        assert(verify_blob_request_signature(&host.request));
        assert(hash_is_equal(&host.request.data.blob.label, &label));
        assert(memcmp(host.request.data.blob.owner.b, identity.pub.b, KEY_SIZE) == 0);
        assert(host.request.data.blob.ciphertext_size == sizeof(host.bytes));
    } else {
        assert(host.writes == 2 && buffer->size == sizeof(host.bytes));
        memcpy(host.bytes, buffer->b, sizeof(host.bytes));
    }
    if (host.immediate) {
        client_return_buffer(cli, buffer);
    } else {
        host.held = buffer;
    }
    return CLIENT_OK;
}

int request_end(struct Client* cli, ContextID id) {
    assert(host.writes == 2);
    Hasher hasher = new_hasher();
    hash_update(&hasher, host.bytes, sizeof(host.bytes));
    HashT hash = hash_finalize(&hasher);
    assert(hash_is_equal(&hash, &host.request.data.blob.ciphertext_hash));
    assert(memcmp(host.bytes, envelope, ACCOUNT_KEY_ENVELOPE_SIZE) == 0);

    AccountHeader updated = {0};
    KeyPair keys = {0};
    assert(decrypt_account_header(
        &updated, &keys, &identity.pub, "alice", password,
        sizeof(password) - 1, host.bytes, sizeof(host.bytes)
    ) == 0);
    assert(updated.current_recipient_page == original.current_recipient_page + 1);
    assert(memcmp(updated.data_key.b, original.data_key.b, KEY_SIZE) == 0);
    assert(memcmp(&keys, &identity, sizeof(keys)) == 0);
    sodium_memzero(&updated, sizeof(updated));
    sodium_memzero(&keys, sizeof(keys));

    if (host.failure == 3) {
        return CLIENT_ERR;
    }
    uint8_t reply[BLOB_PUT_RESPONSE_SIZE];
    marshal_blob_put_response(reply, host.failure == 4 ? BLOB_PUT_REJECTED : BLOB_PUT_STORED);
    uint64_t consumed;
    assert(client_parse_response(cli, id, reply, sizeof(reply), &consumed) ==
           (host.failure == 4 ? CLIENT_ERR : CLIENT_PARSE_DONE));
    return CLIENT_OK;
}

void request_abort(struct Client* cli, ContextID id) {
    (void)cli;
    (void)id;
}

static struct Client* setup_client(void) {
    memset(&host, 0, sizeof(host));
    struct Client* cli = init_client(0);
    assert(cli);
    cli->keys = identity;
    cli->account = original;
    memcpy(cli->account_key_envelope, envelope, ACCOUNT_KEY_ENVELOPE_SIZE);
    memcpy(cli->username, "alice", 6);
    cli->logged_in = true;
    return cli;
}

static void assert_resources_released(struct Client* cli) {
    for (size_t i = 0; i < BUFFER_BUCKETS; i++) {
        assert(cli->pool.buckets[i].available == cli->pool.buckets[i].capacity);
    }
    destroy_client(cli);
}

static void upload_update(bool immediate, int failure, bool cancel) {
    struct Client* cli = setup_client();
    host.immediate = immediate;
    host.failure = failure;
    AccountHeader updated = original;
    updated.current_recipient_page++;
    ContextID id;
    assert(account_header_put(cli, &updated, &id) == CLIENT_OK);
    blob_put_on_complete(cli, id, upload_complete_callback, &host);
    memset(&updated, 0, sizeof(updated)); // Upload owns ciphertext, not the caller's header.
    assert(!host.writes);

    client_poll(cli);
    if (cancel) {
        assert(client_cancel_request(cli, id) == CLIENT_OK);
    } else if (failure != 1 && failure != 2) {
        if (host.held) {
            client_return_buffer(cli, host.held);
            host.held = NULL;
        }
        client_poll(cli);
    }
    assert(host.callbacks == 1);
    assert(host.result == (failure || cancel ? CLIENT_ERR : CLIENT_PARSE_DONE));
    if (host.held) {
        assert(cli->net.states[id].state == CON_CLOSING);
        if (host.writes == 2) {
            // Acknowledgement releases the owned source, but not the host's send copy.
            assert(memcmp(host.held->b, host.bytes, sizeof(host.bytes)) == 0);
        }
        client_return_buffer(cli, host.held);
        host.held = NULL;
    }
    assert(cli->net.states[id].state == CON_DEAD);
    assert_resources_released(cli);
}

static void rejected_updates(void) {
    struct Client* cli = setup_client();
    AccountHeader updated = original;
    ContextID id = 0;
    updated.data_key.b[0] ^= 1;
    assert(account_header_put(cli, &updated, &id) == CLIENT_ERR);
    updated = original;
    updated.signing_seed.b[0] ^= 1;
    assert(account_header_put(cli, &updated, &id) == CLIENT_ERR);
    updated = original;
    updated.first_recipient_page = updated.current_recipient_page + 1;
    assert(account_header_put(cli, &updated, &id) == CLIENT_ERR);
    cli->logged_in = false;
    assert(account_header_put(cli, &original, &id) == CLIENT_ERR);
    cli->logged_in = true;

    ContextID reserved[MAX_CONNS];
    size_t count = 0;
    for (;;) {
        ContextID next = networker_new_context(&cli->net);
        if (!valid_id(next)) {
            break;
        }
        reserved[count++] = next;
    }
    assert(account_header_put(cli, &original, &id) == CLIENT_CONN_BUSY);
    assert(!id && !host.writes);
    for (size_t i = 0; i < count; i++) {
        networker_close_context(&cli->net, reserved[i]);
    }
    assert_resources_released(cli);
}

int main(void) {
    uint8_t seed[32] = {9};
    assert(sodium_init() >= 0);
    assert(crypto_sign_seed_keypair(identity.pub.b, identity.priv.b, seed) == 0);
    memcpy(original.signing_seed.b, seed, sizeof(seed));
    original.data_key = (Key){{11}};
    assert(encrypt_account_header(
        envelope, "alice", password, sizeof(password) - 1, &original
    ) == 0);
    static const uint8_t prefix[] = "sz/account-header";
    Hasher hasher = new_hasher();
    hash_update(&hasher, prefix, sizeof(prefix) - 1);
    HashT expected = hash_finalize(&hasher);
    account_header_label(&label);
    assert(hash_is_equal(&label, &expected));

    upload_update(false, 0, false);
    upload_update(true, 0, false);
    for (int failure = 1; failure <= 4; failure++) {
        upload_update(true, failure, false);
    }
    upload_update(false, 0, true);
    rejected_updates();
    sodium_memzero(&identity, sizeof(identity));
    sodium_memzero(&original, sizeof(original));
    return 0;
}
