/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "response_test.h"
#include "client.h"
#include "contacts/contact_exchange.h"
#include "contacts/contact_page_requests.h"
#include "contacts/contact_page_codec.h"
#include "contacts/pending_contacts.h"
#include "permissions/permission.h"
#include "crypto/encrypted_blob_reader.h"
#include "sz_common/crypto.h"
#include "sz_common/hash.h"
#include <stdlib.h>
#include <sodium.h>

typedef struct HostRequest {
    RequestKind kind;
    Buffer* pending;
    Buffer ciphertext;
    HashT registered;
    bool ended, pending_list;
} HostRequest;
static HostRequest host[MAX_CONNS];
static Buffer stored_pending;
static size_t callbacks;
static int last_result;

int request_begin(struct Client* cli, ContextID id) {
    (void)cli;
    assert(!host[id].pending);
    free(host[id].ciphertext.b);
    host[id] = (HostRequest){0};
    return CLIENT_OK;
}

int request_write(struct Client* cli, ContextID id, Buffer* buffer) {
    HostRequest* request = &host[id];
    assert(!request->pending);
    if (!request->kind) {
        HashT hash;
        Request parsed = {.data.hash_batch = {.hashes = &hash, .capacity = 1}};
        assert(parse_request(&parsed, buffer->b, buffer->size) == 0);
        request->kind = parsed.kind;
        if (parsed.kind == REQUEST_NEW_PERMISSIONS) {
            assert(parsed.data.hash_batch.count == 1 && valid_hash_batch_request(&parsed));
            request->registered = hash;
        } else {
            assert(parsed.kind == REQUEST_BLOB_PUT && verify_blob_request_signature(&parsed));
            HashT label;
            pending_contacts_label(&label);
            request->pending_list = hash_is_equal(&label, &parsed.data.blob.label);
            if (!request->pending_list) {
                contact_page_label(&label, cli->account.current_contact_page);
                assert(hash_is_equal(&label, &parsed.data.blob.label));
            }
            request->ciphertext.cap = (uint32_t)parsed.data.blob.ciphertext_size;
            request->ciphertext.b = malloc(request->ciphertext.cap);
            assert(request->ciphertext.b);
        }
    } else {
        assert(request->kind == REQUEST_BLOB_PUT);
        assert(buffer->size <= request->ciphertext.cap - request->ciphertext.size);
        memcpy(request->ciphertext.b + request->ciphertext.size, buffer->b, buffer->size);
        request->ciphertext.size += buffer->size;
    }
    request->pending = buffer;
    return CLIENT_OK;
}

int request_end(struct Client* cli, ContextID id) {
    (void)cli;
    host[id].ended = true;
    return CLIENT_OK;
}

void request_abort(struct Client* cli, ContextID id) {
    (void)cli;
    (void)id;
}

static void returned(struct Client* cli, ContextID id) {
    Buffer* pending = host[id].pending;
    host[id].pending = NULL;
    if (pending) {
        client_return_buffer(cli, pending);
    }
}

static void send_request(struct Client* cli, ContextID id) {
    host[id].ended = false;
    for (size_t step = 0; step < 10 && !host[id].ended; step++) {
        client_poll(cli);
        if (!host[id].ended) {
            returned(cli, id);
        }
    }
    assert(host[id].ended);
}

static void acknowledge(struct Client* cli, ContextID id, bool accepted) {
    uint8_t reply[6];
    if (host[id].kind == REQUEST_NEW_PERMISSIONS) {
        assert(marshal_hash_batch_response(reply, host[id].kind,
            accepted ? HASH_BATCH_APPLIED : HASH_BATCH_REJECTED) == sizeof(reply));
    } else {
        assert(marshal_blob_put_response(reply,
            accepted ? BLOB_PUT_STORED : BLOB_PUT_REJECTED) == sizeof(reply));
    }
    if (accepted && host[id].pending_list) {
        free(stored_pending.b);
        stored_pending = (Buffer){.b = malloc(host[id].ciphertext.size),
            .size = host[id].ciphertext.size, .cap = host[id].ciphertext.size};
        assert(stored_pending.b);
        memcpy(stored_pending.b, host[id].ciphertext.b, stored_pending.size);
    }
    assert(test_parse_response(cli, id, reply, sizeof(reply)) ==
           (accepted ? CLIENT_PARSE_DONE : CLIENT_ERR));
}

static void exchange_ready(
    struct Client* cli, ContactExchange* exchange, int result, void* context
) {
    assert(context == &callbacks && exchange->request == 0);
    if (exchange->phase == CONTACT_EXCHANGE_COMPLETE) {
        assert(contact_list_find_by_key(&cli->contacts, &exchange->permission.recipient));
    }
    callbacks++;
    last_result = result;
}

static struct Client* setup(void) {
    memset(host, 0, sizeof(host));
    stored_pending = (Buffer){0};
    callbacks = 0;
    last_result = 0;
    struct Client* cli = init_client(0);
    assert(cli && new_keypair(&cli->keys) == 0);
    cli->logged_in = true;
    cli->account.data_key = (Key){{9}};
    // One existing contact shares the page; adding must preserve it and keep key ordering.
    cli->contacts.contacts = calloc(1, sizeof(Contact));
    assert(cli->contacts.contacts);
    cli->contacts.size = 1;
    Contact* existing = cli->contacts.contacts;
    existing->received_permission = (Perm){.recipient = cli->keys.pub, .kind = PERMISSION_CONTACT};
    existing->name = malloc(4);
    assert(existing->name);
    memcpy(existing->name, "Old", 4);
    existing->name_size = 3;
    return cli;
}

static void destroy(struct Client* cli) {
    for (ContextID id = 1; id < MAX_CONNS; id++) {
        returned(cli, id);
        free(host[id].ciphertext.b);
    }
    free(stored_pending.b);
    stored_pending = (Buffer){0};
    destroy_client(cli);
}

static ContextID persist_then_register(struct Client* cli, ContactExchange* exchange) {
    assert(exchange->phase == CONTACT_EXCHANGE_PERSISTING);
    ContextID saving = exchange->request;
    send_request(cli, saving);
    assert(host[saving].pending_list);
    acknowledge(cli, saving, true);
    assert(exchange->phase == CONTACT_EXCHANGE_REGISTERING && exchange->request != saving);
    returned(cli, saving);
    send_request(cli, exchange->request);
    return exchange->request;
}

static void cleanup_pending(struct Client* cli, ContactExchange* exchange, bool accepted) {
    assert(exchange->phase == CONTACT_EXCHANGE_CLEANING);
    ContextID cleanup = exchange->request;
    send_request(cli, cleanup);
    assert(host[cleanup].pending_list);
    acknowledge(cli, cleanup, accepted);
    returned(cli, cleanup);
    assert(exchange->phase == CONTACT_EXCHANGE_COMPLETE && cli->pending_contacts.size == 0);
}

static PendingContacts reload_pending(struct Client* cli) {
    uint8_t* bytes = malloc(stored_pending.size);
    assert(bytes);
    memcpy(bytes, stored_pending.b, stored_pending.size);
    BlobCrypt crypt = {0};
    assert(decrypt_blob_header(&crypt, bytes, ENCRYPTED_BLOB_HEADER_SIZE, &cli->account.data_key) == 0);
    Buffer body = {bytes + ENCRYPTED_BLOB_HEADER_SIZE,
        stored_pending.size - ENCRYPTED_BLOB_HEADER_SIZE,
        stored_pending.size - ENCRYPTED_BLOB_HEADER_SIZE};
    assert(decrypt_blob_chunk(&crypt, &body, true) == 0);
    PendingContacts pending = {0};
    assert(parse_pending_contacts(&pending, body.b, body.size, &cli->keys.pub) == CLIENT_OK);
    free(bytes);
    return pending;
}

static void save_round_trip(bool reject_first, bool cleanup_accepted) {
    struct Client* cli = setup();
    KeyPair peer;
    assert(new_keypair(&peer) == 0);
    ContactExchange exchange = {0};
    assert(contact_exchange_begin(cli, &exchange, &peer.pub, exchange_ready, &callbacks) == CLIENT_OK);
    assert(exchange.phase == CONTACT_EXCHANGE_PERSISTING && !callbacks);
    Perm premature;
    assert(create_contact_permission(&premature, &peer, &cli->keys.pub) == 0);
    assert(contact_exchange_finish(cli, &exchange, &premature, "Bob", 3) == CLIENT_ERR);
    ContextID registration = persist_then_register(cli, &exchange);
    HashT issued_hash = hash_perm(&exchange.permission);
    assert(hash_is_equal(&issued_hash, &host[registration].registered));
    acknowledge(cli, registration, true);
    assert(exchange.phase == CONTACT_EXCHANGE_READY && callbacks == 1);

    Perm scanned;
    assert(create_contact_permission(&scanned, &peer, &cli->keys.pub) == 0);
    for (int invalid = 0; invalid < 5; invalid++) {
        Perm changed = scanned;
        if (invalid == 0) {
            changed.kind = PERMISSION_FEED;
        } else if (invalid == 1) {
            changed.giver.b[0] ^= 1;
        } else if (invalid == 2) {
            changed.recipient.b[0] ^= 1;
        } else if (invalid == 3) {
            changed.signature.b[0] ^= 1;
        }
        assert(contact_exchange_finish(cli, &exchange, &changed, "Bob", invalid == 4 ? 65 : 3) == CLIENT_ERR);
        assert(exchange.phase == CONTACT_EXCHANGE_READY && !exchange.request && cli->contacts.size == 1);
    }
    // The actual QR renderer is separate; its decoded permission uses the canonical wire format.
    uint8_t qr[CONTACT_PERMISSION_SIZE];
    assert(marshal_perm(qr, &scanned) == sizeof(qr));
    assert(unmarshal_perm(qr, sizeof(qr), &scanned) == sizeof(qr));
    char name[] = "Bob";
    assert(contact_exchange_finish(cli, &exchange, &scanned, name, 3) == CLIENT_OK);
    ContextID saving = exchange.request;
    assert(exchange.phase == CONTACT_EXCHANGE_SAVING && cli->contacts.size == 1);
    assert(saving != registration); // The first request's send buffer is still held by the host.
    returned(cli, registration);
    name[0] = 'X';
    send_request(cli, saving);
    assert(cli->contacts.size == 1);
    acknowledge(cli, saving, !reject_first);
    returned(cli, saving);
    if (reject_first) {
        assert(exchange.phase == CONTACT_EXCHANGE_READY && last_result == CLIENT_ERR);
        assert(cli->contacts.size == 1);
        assert(contact_exchange_finish(cli, &exchange, &scanned, "Bob", 3) == CLIENT_OK);
        saving = exchange.request;
        send_request(cli, saving);
        acknowledge(cli, saving, true);
        returned(cli, saving);
    }
    cleanup_pending(cli, &exchange, cleanup_accepted);
    PendingContacts remaining = reload_pending(cli);
    assert(remaining.size == (cleanup_accepted ? 0 : 1));
    pending_contacts_prune(&remaining, &cli->contacts);
    assert(remaining.size == 0); // A stale record must never be mistaken for an unused active permission.
    free(remaining.permissions);

    // Decode the uploaded page too: installation alone would not prove the new entry was persisted.
    BlobCrypt crypt = {0};
    Buffer* ciphertext = &host[saving].ciphertext;
    assert(decrypt_blob_header(&crypt, ciphertext->b, ENCRYPTED_BLOB_HEADER_SIZE,
                               &cli->account.data_key) == 0);
    Buffer page = {ciphertext->b + ENCRYPTED_BLOB_HEADER_SIZE,
        ciphertext->cap - ENCRYPTED_BLOB_HEADER_SIZE,
        ciphertext->size - ENCRYPTED_BLOB_HEADER_SIZE};
    assert(decrypt_blob_chunk(&crypt, &page, true) == 0);
    ContactList persisted = {0};
    uint64_t number;
    assert(parse_contact_page(&persisted, &number, page.b, page.size, &cli->keys.pub) == 0);
    assert(number == 0 && persisted.size == 2);
    assert(contact_list_find_by_key(&persisted, &peer.pub));
    contact_list_destroy(&persisted);
    assert(exchange.phase == CONTACT_EXCHANGE_COMPLETE && last_result == CLIENT_PARSE_DONE);
    Contact* contact = contact_list_find_by_key(&cli->contacts, &peer.pub);
    assert(contact && cli->contacts.size == 2 && contact->page_number == 0);
    assert(strcmp(contact->name, "Bob") == 0);
    assert(hash_is_equal(&contact->issued_contact_permission_hash, &issued_hash));
    HashT received = hash_perm(&contact->received_permission);
    assert(valid_signature(&peer.pub, &contact->received_permission.signature, &received));
    assert(memcmp(cli->contacts.contacts[0].public_key.b, cli->contacts.contacts[1].public_key.b, KEY_SIZE) < 0);
    assert(contact_exchange_finish(cli, &exchange, &scanned, "Bob", 3) == CLIENT_ERR);
    destroy(cli);
}

static void registration_retry_and_cancel(void) {
    struct Client* cli = setup();
    KeyPair peer;
    assert(new_keypair(&peer) == 0);
    ContactExchange exchange = {0};
    assert(contact_exchange_begin(cli, &exchange, &peer.pub, exchange_ready, &callbacks) == CLIENT_OK);
    ContextID id = persist_then_register(cli, &exchange);
    HashT first = hash_perm(&exchange.permission);
    acknowledge(cli, id, false);
    returned(cli, id);
    assert(exchange.phase == CONTACT_EXCHANGE_PREPARED && last_result == CLIENT_ERR);
    assert(contact_exchange_begin(cli, &exchange, &peer.pub, exchange_ready, &callbacks) == CLIENT_OK);
    HashT retry = hash_perm(&exchange.permission);
    assert(hash_is_equal(&first, &retry));
    id = persist_then_register(cli, &exchange);
    acknowledge(cli, id, true);
    returned(cli, id);
    Perm permission;
    assert(create_contact_permission(&permission, &peer, &cli->keys.pub) == 0);
    assert(contact_exchange_finish(cli, &exchange, &permission, "Bob", 3) == CLIENT_OK);
    assert(client_cancel_request(cli, exchange.request) == CLIENT_OK);
    assert(exchange.phase == CONTACT_EXCHANGE_READY && cli->contacts.size == 1);
    assert(last_result == CLIENT_ERR);
    destroy(cli);
}

static void first_contact(void) {
    struct Client* cli = setup();
    contact_list_destroy(&cli->contacts); // A new account has no saved page 0 yet.
    KeyPair peer;
    assert(new_keypair(&peer) == 0);
    ContactExchange exchange = {0};
    assert(contact_exchange_begin(cli, &exchange, &peer.pub, exchange_ready, &callbacks) == CLIENT_OK);
    ContextID id = persist_then_register(cli, &exchange);
    acknowledge(cli, id, true);
    returned(cli, id);
    Perm permission;
    assert(create_contact_permission(&permission, &peer, &cli->keys.pub) == 0);
    assert(contact_exchange_finish(cli, &exchange, &permission, "First", 5) == CLIENT_OK);
    id = exchange.request;
    send_request(cli, id);
    acknowledge(cli, id, true);
    returned(cli, id);
    cleanup_pending(cli, &exchange, true);
    assert(exchange.phase == CONTACT_EXCHANGE_COMPLETE && cli->contacts.size == 1);
    assert(cli->contacts.contacts[0].page_number == 0);
    assert(cli->account.first_contact_page == 0 && cli->account.current_contact_page == 0);
    destroy(cli);
}

static void restore_after_restart(void) {
    struct Client* cli = setup();
    KeyPair peer;
    assert(new_keypair(&peer) == 0);
    ContactExchange exchange = {0};
    assert(contact_exchange_begin(cli, &exchange, &peer.pub, exchange_ready, &callbacks) == CLIENT_OK);
    ContextID id = persist_then_register(cli, &exchange);
    HashT original = hash_perm(&exchange.permission);
    // Registration outcome is uncertain, but the previously stored permission is recoverable.
    assert(client_cancel_request(cli, id) == CLIENT_OK);
    returned(cli, id);
    PendingContacts restored = reload_pending(cli);
    KeyPair identity = cli->keys;
    destroy(cli);

    cli = setup();
    cli->keys = identity;
    cli->contacts.contacts[0].received_permission.recipient = identity.pub;
    cli->pending_contacts = restored;
    exchange = (ContactExchange){0};
    assert(contact_exchange_begin(cli, &exchange, &peer.pub, exchange_ready, &callbacks) == CLIENT_OK);
    HashT resumed = hash_perm(&exchange.permission);
    assert(hash_is_equal(&original, &resumed));
    id = persist_then_register(cli, &exchange);
    acknowledge(cli, id, true);
    returned(cli, id);
    assert(exchange.phase == CONTACT_EXCHANGE_READY && cli->pending_contacts.size == 1);
    destroy(cli);
}

static void pending_save_failure(void) {
    struct Client* cli = setup();
    Key peer = {{42}};
    ContactExchange exchange = {0};
    assert(contact_exchange_begin(cli, &exchange, &peer, exchange_ready, &callbacks) == CLIENT_OK);
    ContactExchange concurrent = {0};
    Key other = {{43}};
    assert(contact_exchange_begin(cli, &concurrent, &other, NULL, NULL) == CLIENT_CONN_BUSY);
    assert(concurrent.phase == CONTACT_EXCHANGE_EMPTY && cli->pending_contacts.size == 1);

    ContextID id = exchange.request;
    send_request(cli, id);
    assert(host[id].pending_list);
    acknowledge(cli, id, false);
    returned(cli, id);
    assert(exchange.phase == CONTACT_EXCHANGE_PREPARED && last_result == CLIENT_ERR);
    assert(cli->pending_contacts.size == 1 && !stored_pending.b);
    HashT original = hash_perm(&exchange.permission);
    assert(contact_exchange_begin(cli, &exchange, &peer, exchange_ready, &callbacks) == CLIENT_OK);
    id = persist_then_register(cli, &exchange);
    HashT retried = hash_perm(&exchange.permission);
    assert(hash_is_equal(&original, &retried));
    acknowledge(cli, id, true);
    returned(cli, id);
    destroy(cli);
}

static void pending_codec_validation(void) {
    KeyPair owner;
    assert(new_keypair(&owner) == 0);
    Perm permissions[2];
    Key peers[2] = {{{2}}, {{1}}};
    for (size_t i = 0; i < 2; i++) {
        assert(create_contact_permission(&permissions[i], &owner, &peers[i]) == 0);
    }

    uint8_t bytes[PENDING_CONTACTS_HEADER_SIZE + 2 * CONTACT_PERMISSION_SIZE + 1];
    Buffer wire = {.b = bytes, .cap = sizeof(bytes)};
    PendingContacts source = {.permissions = permissions, .size = 2};
    PendingContacts parsed = {0};
    assert(marshal_pending_contacts(&wire, &source) == CLIENT_OK);
    assert(parse_pending_contacts(&parsed, wire.b, wire.size, &owner.pub) == CLIENT_OK);
    assert(parsed.size == 2 && parsed.permissions != permissions);
    assert(pending_contact_find(&parsed, &peers[0]));
    assert(pending_contact_find(&parsed, &peers[1]));
    Perm* retained = parsed.permissions;

    // Invalid storage must not replace a previously loaded list.
    for (size_t size = 0; size < wire.size; size++) {
        assert(parse_pending_contacts(&parsed, wire.b, size, &owner.pub) == CLIENT_ERR);
        assert(parsed.permissions == retained && parsed.size == 2);
    }
    assert(parse_pending_contacts(&parsed, wire.b, wire.size + 1, &owner.pub) == CLIENT_ERR);
    size_t corrupt[] = {1, 3, 7, PENDING_CONTACTS_HEADER_SIZE,
        PENDING_CONTACTS_HEADER_SIZE + 65}; // Version, kind, count, giver, permission kind.
    for (size_t i = 0; i < sizeof(corrupt) / sizeof(corrupt[0]); i++) {
        wire.b[corrupt[i]] ^= 1;
        assert(parse_pending_contacts(&parsed, wire.b, wire.size, &owner.pub) == CLIENT_ERR);
        assert(parsed.permissions == retained && parsed.size == 2);
        wire.b[corrupt[i]] ^= 1;
    }

    memcpy(wire.b + PENDING_CONTACTS_HEADER_SIZE + CONTACT_PERMISSION_SIZE,
           wire.b + PENDING_CONTACTS_HEADER_SIZE, CONTACT_PERMISSION_SIZE);
    assert(parse_pending_contacts(&parsed, wire.b, wire.size, &owner.pub) == CLIENT_ERR);
    assert(parsed.permissions == retained && parsed.size == 2);
    assert(memcmp(pending_contact_find(&parsed, &peers[1])->recipient.b,
                  peers[1].b, KEY_SIZE) == 0); // Parsed records own their bytes.

    source.size = 0;
    assert(marshal_pending_contacts(&wire, &source) == CLIENT_OK);
    assert(wire.size == PENDING_CONTACTS_HEADER_SIZE);
    assert(parse_pending_contacts(&parsed, wire.b, wire.size, &owner.pub) == CLIENT_OK);
    assert(!parsed.permissions && !parsed.size);
}

int main(void) {
    save_round_trip(false, true);
    save_round_trip(true, true);
    save_round_trip(false, false);
    registration_retry_and_cancel();
    first_contact();
    restore_after_restart();
    pending_save_failure();
    pending_codec_validation();
    return 0;
}
