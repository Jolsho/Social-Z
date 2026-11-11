/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "response_test.h"
#include "client.h"
#include "account/login.h"
#include "feed/feed_directory_requests.h"
#include "contacts/contact_page_requests.h"
#include "contacts/contact_page_codec.h"
#include "contacts/pending_contacts.h"
#include "permissions/permission.h"
#include <stdlib.h>
#include "blob/blob_put.h"
#include "networking/context.h"
#include "sz_common/hash.h"
#include "sz_common/crypto.h"
#include <sodium.h>
#include <assert.h>

static const uint8_t password[] = "my test password";
static KeyPair identity;
static Key owner_key;
static AccountHeader account_header;
static uint8_t blob[ENCRYPTED_ACCOUNT_HEADER_SIZE];

typedef struct Host {
    struct Client* cli;
    ContextID id;
    uint8_t request[6 + ACCOUNT_USERNAME_MAX];
    size_t size, calls;
    bool fail, synchronous, retain;
    Buffer* pending;
    int response;
    bool directory_request, contact_request, pending_request;
    int pending_mode;
    uint64_t contact_page;
} Host;


static HashT blob_hash(const uint8_t* bytes) {
    Hasher hasher = new_hasher();
    hash_update(&hasher, bytes, ENCRYPTED_ACCOUNT_HEADER_SIZE);
    return hash_finalize(&hasher);
}

static void reply_metadata(uint8_t reply[ACCOUNT_RESPONSE_METADATA_SIZE], const uint8_t* bytes, const Key* account) {
    AccountResponseMetadata metadata = {
        .account = *account,
        .hash = blob_hash(bytes),
        .size = ENCRYPTED_ACCOUNT_HEADER_SIZE,
    };
    marshal_account_response_metadata(reply, &metadata);
}

static int deliver_blob(Host* host, const uint8_t* bytes, size_t chunk_size) {
    HashT hash = blob_hash(bytes);
    int r = CLIENT_OK;
    for (size_t offset = 0; offset < ENCRYPTED_ACCOUNT_HEADER_SIZE && r == CLIENT_OK;) {
        uint8_t chunk[HASH_SIZE + sizeof(uint64_t) + ENCRYPTED_ACCOUNT_HEADER_SIZE];
        memcpy(chunk, hash.b, HASH_SIZE);
        size_t prefix = HASH_SIZE;
        if (!offset) {
            uint64_t size = ENCRYPTED_ACCOUNT_HEADER_SIZE;
            memcpy(chunk + prefix, &size, sizeof(size));
            prefix += sizeof(size);
        }
        size_t n = ENCRYPTED_ACCOUNT_HEADER_SIZE - offset;
        if (n > chunk_size) n = chunk_size;
        memcpy(chunk + prefix, bytes + offset, n);
        r = test_parse_response(host->cli, host->id, chunk, prefix + n);
        memset(chunk, 0, sizeof(chunk));
        offset += n;
        if (offset < ENCRYPTED_ACCOUNT_HEADER_SIZE) assert(!client_is_logged_in(host->cli));
    }
    return r;
}

static Host* active_host;

int request_write(struct Client* cli, ContextID id, struct Buffer* buff) {
    Host* host = active_host;
    assert(host && host->cli == cli);
    assert(buff == &cli->net.send_buffers[id]);
    assert(cli->net.states[id].send_owner == BUFFER_TRANSPORT &&
        cli->net.states[id].state == CON_RECEIVING);
    assert(buff->size <= sizeof(host->request));
    host->id = id;
    host->size = buff->size;
    host->calls++;
    memcpy(host->request, buff->b, buff->size);
    Request request;
    assert(parse_request(&request, buff->b, buff->size) == 0);
    host->directory_request = host->contact_request = host->pending_request = false;
    if (request.kind == REQUEST_BLOB_GET) {
        HashT label;
        feed_directory_label(&label);
        host->directory_request = hash_is_equal(&request.data.blob.label, &label);
        if (!host->directory_request) {
            LoginOperation* login = cli->net.states[id].context;
            if (login->phase == LOGIN_PENDING_CONTACTS) {
                host->pending_request = true;
                pending_contacts_label(&label);
            } else {
                assert(login->phase == LOGIN_CONTACTS);
                host->contact_request = true;
                host->contact_page = login->contact_page;
                contact_page_label(&label, host->contact_page);
            }
            assert(hash_is_equal(&request.data.blob.label, &label));
        }
        assert(memcmp(request.data.blob.owner.b, identity.pub.b, KEY_SIZE) == 0);
    } else {
        assert(request.kind == REQUEST_ACCOUNT);
        assert(strcmp(request.data.username, "alice") == 0);
    }
    if (host->retain) {
        assert(!host->pending);
        host->pending = buff;
    } else client_return_buffer(cli, buff);
    return CLIENT_OK;
}

static int deliver_directory(Host* host, bool malformed) {
    FeedDirectoryEntry entries[] = {
        {.id = {{1}}, .first_page_number = 2, .current_page_number = 7,
         .first_recipient_page = 1, .current_recipient_page = 3},
        {.id = {{2}}, .current_page_number = 3},
    };
    FeedDirectory directory = {.entries = entries, .size = 2};
    uint8_t bytes[512];
    Buffer wire = {bytes, sizeof(bytes), 0};
    size_t size;
    assert(marshal_feed_directory(bytes, sizeof(bytes), &size, &directory) == FEED_DIRECTORY_OK);
    wire.size = (uint32_t)size;
    if (malformed) {
        bytes[3] = 3;
    }
    HashT hash;
    assert(blob_encrypt_in_place(&wire, &account_header.data_key, &hash) == CLIENT_OK);
    uint8_t reply[HASH_SIZE + sizeof(uint64_t) + sizeof(bytes)];
    memcpy(reply, hash.b, HASH_SIZE);
    uint64_t total = wire.size;
    memcpy(reply + HASH_SIZE, &total, sizeof(total));
    memcpy(reply + HASH_SIZE + sizeof(total), wire.b, wire.size);
    return test_parse_response(
        host->cli, host->id, reply, HASH_SIZE + sizeof(total) + wire.size
    );
}

static int deliver_contacts(Host* host, uint64_t page_number, int failure) {
    HashT* hashes = NULL;
    uint32_t count = failure == 5 ? 4096 : 0;
    if (count) {
        hashes = calloc(count, sizeof(HashT));
        assert(hashes);
    }
    Contact contact = {
        .public_key = {{(uint8_t)(failure == 3 ? 1 : page_number)}},
        .page_number = page_number, .name = "Bob", .name_size = 3,
        .issued_feed_permission_hashes = hashes, .issued_feed_permission_count = count,
        .received_permission = {.recipient = identity.pub, .kind = PERMISSION_CONTACT},
    };
    contact.received_permission.giver = contact.public_key;
    if (failure == 4) {
        contact.received_permission.recipient.b[0] ^= 1;
    }
    ContactList list = {.contacts = &contact, .size = failure == 6 ? 0 : 1};
    size_t capacity = encrypted_blob_size(contact_page_size(&list, page_number, NULL));
    Buffer wire = {.b = malloc(capacity), .cap = (uint32_t)capacity};
    assert(wire.b);
    size_t size;
    assert(marshal_contact_page(wire.b, wire.cap, &size, &list, page_number, NULL) == 0);
    wire.size = (uint32_t)size;
    if (failure == 2) {
        wire.b[1] = 99;
    }
    HashT hash;
    assert(blob_encrypt_in_place(&wire, &account_header.data_key, &hash) == CLIENT_OK);
    int result = CLIENT_OK;
    for (size_t offset = 0; offset < wire.size && result == CLIENT_OK;) {
        size_t take = wire.size - offset;
        if (take > 997) {
            take = 997;
        }
        uint8_t reply[HASH_SIZE + 8 + 997];
        memcpy(reply, hash.b, HASH_SIZE);
        size_t prefix = HASH_SIZE;
        if (!offset) {
            uint64_t total = wire.size;
            memcpy(reply + prefix, &total, sizeof(total));
            prefix += sizeof(total);
        }
        memcpy(reply + prefix, wire.b + offset, take);
        result = test_parse_response(host->cli, host->id, reply, prefix + take);
        offset += take;
    }
    free(wire.b);
    free(hashes);
    return result;
}

static int deliver_pending(Host* host, int mode) {
    if (!mode) {
        uint8_t missing[BLOB_GET_RESPONSE_SIZE];
        marshal_blob_get_response(missing, BLOB_GET_NOT_FOUND);
        return test_parse_response(host->cli, host->id, missing, sizeof(missing));
    }
    Perm permission;
    Key peer = {{99}};
    assert(create_contact_permission(&permission, &identity, &peer) == 0);
    PendingContacts pending = {.permissions = &permission, .size = 1};
    uint8_t bytes[512];
    Buffer wire = {bytes, sizeof(bytes), 0};
    assert(marshal_pending_contacts(&wire, &pending) == CLIENT_OK);
    if (mode == 2) {
        bytes[3] = 99;
    }
    HashT hash;
    assert(blob_encrypt_in_place(&wire, &account_header.data_key, &hash) == CLIENT_OK);
    uint8_t reply[HASH_SIZE + 8 + sizeof(bytes)];
    memcpy(reply, hash.b, HASH_SIZE);
    uint64_t total = wire.size;
    memcpy(reply + HASH_SIZE, &total, sizeof(total));
    memcpy(reply + HASH_SIZE + 8, wire.b, wire.size);
    return test_parse_response(host->cli, host->id, reply, HASH_SIZE + 8 + wire.size);
}

int request_begin(struct Client* cli, ContextID id) {
    assert(active_host && active_host->cli == cli);
    (void)id;
    return CLIENT_OK;
}

int request_end(struct Client* cli, ContextID id) {
    Host* host = active_host;
    if (host->fail) {
        return CLIENT_ERR;
    }
    if (host->synchronous && host->pending_request) {
        host->response = deliver_pending(host, host->pending_mode);
    } else if (host->synchronous && host->contact_request) {
        host->response = deliver_contacts(host, host->contact_page, 0);
    } else if (host->synchronous && host->directory_request) {
        host->response = deliver_directory(host, false);
    } else if (host->synchronous) {
        uint8_t reply[ACCOUNT_RESPONSE_METADATA_SIZE];
        reply_metadata(reply, blob, &identity.pub);
        host->response = test_parse_response(cli, id, reply, sizeof(reply));
        memset(reply, 0, sizeof(reply));
        if (host->response == CLIENT_OK) {
            host->response = deliver_blob(host, blob, 11);
        }
    }
    return CLIENT_OK;
}

void request_abort(struct Client* cli, ContextID id) {
    assert(active_host && active_host->cli == cli);
    (void)id;
}

static Host new_host(void) {
    Host host = {.cli = init_client(0)};
    assert(host.cli);
    return host;
}

static void begin(Host* host, const uint8_t* pwd, size_t size) {
    active_host = host;
    assert(client_login(host->cli, "alice", pwd, size, &host->id) == CLIENT_OK);
    assert(host->size == 11 && host->request[1] == 1 && host->request[3] == 1);
    assert(host->request[4] == 0 && host->request[5] == 5);
    assert(memcmp(host->request + 6, "alice", 5) == 0);
    assert(!client_is_logged_in(host->cli));
}

static void resolve(Host* host, const uint8_t* bytes, const Key* account) {
    uint8_t reply[ACCOUNT_RESPONSE_METADATA_SIZE];
    reply_metadata(reply, bytes, account);
    assert(test_parse_response(host->cli, host->id, reply, sizeof(reply)) == CLIENT_OK);
    memset(reply, 0, sizeof(reply));
    assert(host->size == 11 && host->request[3] == 1);
    assert(memcmp(host->request + 6, "alice", 5) == 0);
}

static void finish_contacts(Host* host) {
    while (!client_is_logged_in(host->cli)) {
        assert(host->cli->login_id == host->id);
        if (host->pending) {
            client_return_buffer(host->cli, host->pending);
            host->pending = NULL;
        }
        size_t calls = host->calls;
        client_poll(host->cli);
        assert((host->contact_request || host->pending_request) && host->calls == calls + 1);
        if (!host->synchronous) {
            int result = host->pending_request ? deliver_pending(host, host->pending_mode)
                : deliver_contacts(host, host->contact_page, 0);
            assert(result == CLIENT_PARSE_DONE);
        }
    }
    if (host->pending) {
        client_return_buffer(host->cli, host->pending);
        host->pending = NULL;
    }
}

static void finish_login(Host* host) {
    assert(!client_is_logged_in(host->cli) && host->cli->login_id == host->id);
    if (host->pending) {
        client_return_buffer(host->cli, host->pending);
        host->pending = NULL;
    }
    size_t calls = host->calls;
    client_poll(host->cli);
    assert(host->directory_request && host->calls == calls + 1);
    if (!host->synchronous) {
        assert(deliver_directory(host, false) == CLIENT_PARSE_DONE);
    }
    finish_contacts(host);
    assert(client_is_logged_in(host->cli));
    assert(host->cli->contacts.size == 3);
    assert(host->cli->contacts.contacts[0].page_number == 1);
    assert(host->cli->feeds.directory.size == 2);
    assert(host->cli->feeds.directory.entries[0].first_recipient_page == 1);
    assert(host->cli->feeds.directory.entries[0].current_recipient_page == 3);
    assert(host->cli->feeds.items[0].current_page_number == 7);
    assert(!host->cli->feeds.items[0].pages);
    if (host->pending) {
        client_return_buffer(host->cli, host->pending);
        host->pending = NULL;
    }
}

static void assert_locked(struct Client* cli) {
    KeyPair zero = {0};
    assert(!client_is_logged_in(cli) && !cli->login_id);
    assert(memcmp(&cli->keys, &zero, sizeof(zero)) == 0);
    assert(sodium_is_zero((const uint8_t*)&cli->account, sizeof(cli->account)));
    assert(sodium_is_zero(cli->account_key_envelope, sizeof(cli->account_key_envelope)));
    assert(cli->username[0] == '\0');
    assert(!cli->feeds.items && !cli->feeds.directory.entries && !cli->feeds.directory.size);
    assert(!cli->contacts.contacts && !cli->contacts.size);
    assert(!cli->pending_contacts.permissions && !cli->pending_contacts.size);
}

static void password_stays_local(void) {
    const uint8_t other_password[] = "a completely different unlock password";
    const uint8_t* passwords[] = {password, other_password};
    const size_t sizes[] = {sizeof(password) - 1, sizeof(other_password) - 1};
    const uint8_t expected_request[] = {0, 1, 0, 1, 0, 5, 'a', 'l', 'i', 'c', 'e'};
    for (size_t i = 0; i < 2; i++) {
        Host host = new_host();
        host.retain = true;
        begin(&host, passwords[i], sizes[i]);
        LoginOperation* login = host.cli->net.states[host.id].context;
        assert(host.pending->b != login->password.b);
        assert(host.size == sizeof(expected_request));
        assert(memcmp(host.request, expected_request, sizeof(expected_request)) == 0);
        client_return_buffer(host.cli, host.pending);
        host.pending = NULL;
        resolve(&host, blob, &identity.pub);
        assert(host.calls == 1 && !host.pending);
        assert(client_cancel_login(host.cli) == CLIENT_OK);
        destroy_client(host.cli);
    }
}

static void success_and_retry(void) {
    Host host = new_host();
    uint8_t public_key[KEY_SIZE] = {0}, supplied[sizeof(password)];
    assert(client_get_public_key(host.cli, public_key) == CLIENT_ERR);
    memcpy(supplied, password, sizeof(password));
    begin(&host, supplied, sizeof(password) - 1);
    memset(supplied, 0, sizeof(supplied));
    assert(client_login(host.cli, "bob", password, sizeof(password) - 1, &host.id) == CLIENT_CONN_BUSY);
    resolve(&host, blob, &identity.pub);
    LoginOperation* login = host.cli->net.states[host.id].context;
    uint8_t* retained_password = login->password.b;
    size_t retained_capacity = login->password.cap;
    assert(deliver_blob(&host, blob, 7) == CLIENT_PARSE_DONE);
    // Check password wiping before the pool can reuse its allocation for the next request.
    assert(sodium_is_zero(retained_password + sizeof(void*), retained_capacity - sizeof(void*)));
    finish_login(&host);
    assert(!host.cli->login_id && !host.cli->net.states[host.id].context);
    assert(client_get_public_key(host.cli, public_key) == CLIENT_OK);
    assert(memcmp(public_key, identity.pub.b, KEY_SIZE) == 0);
    assert(memcmp(&host.cli->keys, &identity, sizeof(identity)) == 0);
    assert(memcmp(&host.cli->account, &account_header, sizeof(account_header)) == 0);
    assert(client_login(host.cli, "bob", password, sizeof(password) - 1, &host.id) == CLIENT_CONN_BUSY);
    destroy_client(host.cli);

    host = new_host();
    const uint8_t wrong[] = "wrong password";
    begin(&host, wrong, sizeof(wrong) - 1);
    resolve(&host, blob, &identity.pub);
    assert(deliver_blob(&host, blob, 19) == CLIENT_ERR);
    assert_locked(host.cli);
    begin(&host, password, sizeof(password) - 1);
    resolve(&host, blob, &identity.pub);
    /* Cached ciphertext is reused, but still decrypted with this attempt's password. */
    assert(deliver_blob(&host, blob, ENCRYPTED_ACCOUNT_HEADER_SIZE) == CLIENT_PARSE_DONE);
    finish_login(&host);
    destroy_client(host.cli);
}

static void failures_and_cleanup(void) {
    Host host = new_host();
    active_host = &host;
    assert(client_login(host.cli, "", password, sizeof(password) - 1, &host.id) == CLIENT_ERR);
    char oversized[ACCOUNT_USERNAME_MAX + 2];
    memset(oversized, 'a', sizeof(oversized) - 1);
    oversized[sizeof(oversized) - 1] = 0;
    assert(client_login(host.cli, oversized, password, sizeof(password) - 1, &host.id) == CLIENT_ERR);
    assert(client_login(host.cli, "alice", password, LOGIN_PASSWORD_MAX + 1, &host.id) == CLIENT_ERR);
    assert(client_login(host.cli, "alice", NULL, 1, &host.id) == CLIENT_ERR);
    host.fail = true;
    assert(client_login(host.cli, "alice", password, sizeof(password) - 1, &host.id) == CLIENT_ERR);
    assert_locked(host.cli);
    host.fail = false;
    begin(&host, password, sizeof(password) - 1);
    assert(test_parse_response(host.cli, host.id, NULL, 0) == CLIENT_ERR);
    assert_locked(host.cli);
    begin(&host, password, sizeof(password) - 1);
    uint8_t reply[ACCOUNT_RESPONSE_METADATA_SIZE + 1];
    reply_metadata(reply, blob, &identity.pub);
    reply[71]++;
    assert(test_parse_response(host.cli, host.id, reply, ACCOUNT_RESPONSE_METADATA_SIZE) == CLIENT_ERR);
    assert_locked(host.cli);
    begin(&host, password, sizeof(password) - 1);
    reply_metadata(reply, blob, &identity.pub);
    assert(test_parse_response(host.cli, host.id, reply, sizeof(reply)) == CLIENT_ERR);
    assert_locked(host.cli);

    begin(&host, password, sizeof(password) - 1);
    reply_metadata(reply, blob, &identity.pub);
    assert(test_parse_response(host.cli, host.id, reply, ACCOUNT_RESPONSE_METADATA_SIZE) == CLIENT_OK);
    // A repeated metadata reply cannot be mistaken for header payload.
    assert(test_parse_response(host.cli, host.id, reply, ACCOUNT_RESPONSE_METADATA_SIZE) == CLIENT_ERR);
    assert_locked(host.cli);
    begin(&host, password, sizeof(password) - 1);
    ContextID unrelated = networker_new_context(&host.cli->net);
    reply_metadata(reply, blob, &identity.pub);
    assert(test_parse_response(host.cli, unrelated, reply, ACCOUNT_RESPONSE_METADATA_SIZE) == CLIENT_ERR);
    assert(host.cli->login_id == host.id);
    networker_close_context(&host.cli->net, unrelated);
    resolve(&host, blob, &identity.pub);
    uint8_t first[HASH_SIZE + sizeof(uint64_t) + 1];
    HashT hash = blob_hash(blob);
    uint64_t size = ENCRYPTED_ACCOUNT_HEADER_SIZE;
    memcpy(first, hash.b, HASH_SIZE);
    memcpy(first + HASH_SIZE, &size, sizeof(size));
    first[sizeof(first) - 1] = blob[0];
    assert(test_parse_response(host.cli, host.id, first, sizeof(first)) == CLIENT_OK);
    assert(client_cancel_login(host.cli) == CLIENT_OK);
    assert_locked(host.cli);

    begin(&host, password, sizeof(password) - 1);
    resolve(&host, blob, &identity.pub);
    uint8_t corrupted[HASH_SIZE + sizeof(uint64_t) + ENCRYPTED_ACCOUNT_HEADER_SIZE];
    memcpy(corrupted, hash.b, HASH_SIZE);
    size = ENCRYPTED_ACCOUNT_HEADER_SIZE + 1;
    memcpy(corrupted + HASH_SIZE, &size, sizeof(size));
    memcpy(corrupted + HASH_SIZE + sizeof(size), blob, ENCRYPTED_ACCOUNT_HEADER_SIZE);
    assert(test_parse_response(host.cli, host.id, corrupted, sizeof(corrupted)) == CLIENT_ERR);
    assert_locked(host.cli);
    begin(&host, password, sizeof(password) - 1);
    resolve(&host, blob, &identity.pub);
    size = ENCRYPTED_ACCOUNT_HEADER_SIZE;
    memcpy(corrupted + HASH_SIZE, &size, sizeof(size));
    corrupted[sizeof(corrupted) - 1] ^= 1;
    assert(test_parse_response(host.cli, host.id, corrupted, sizeof(corrupted)) == CLIENT_ERR);
    assert_locked(host.cli);
    assert(!store_get_item(&host.cli->blob_store, &hash));
    begin(&host, password, sizeof(password) - 1);
    resolve(&host, blob, &identity.pub);
    uint8_t oversized_chunk[sizeof(corrupted) + 1] = {0};
    memcpy(oversized_chunk, hash.b, HASH_SIZE);
    memcpy(oversized_chunk + HASH_SIZE, &size, sizeof(size));
    assert(test_parse_response(host.cli, host.id, oversized_chunk, sizeof(oversized_chunk)) == CLIENT_ERR);
    assert_locked(host.cli);
    assert(!store_get_item(&host.cli->blob_store, &hash));
    begin(&host, password, sizeof(password) - 1);
    resolve(&host, blob, &identity.pub);
    first[0] ^= 1;
    assert(test_parse_response(host.cli, host.id, first, sizeof(first)) == CLIENT_ERR);
    assert_locked(host.cli);

    begin(&host, password, sizeof(password) - 1);
    Key wrong_account = {{0}};
    resolve(&host, blob, &wrong_account);
    assert(deliver_blob(&host, blob, 17) == CLIENT_ERR);
    assert_locked(host.cli);
    begin(&host, password, sizeof(password) - 1);
    destroy_client(host.cli); /* Pending password is wiped during shutdown. */
}

static void exhausted_resources(void) {
    Host host = new_host();
    active_host = &host;
    for (size_t i = 1; i < MAX_CONNS; i++) assert(valid_id(networker_new_context(&host.cli->net)));
    assert(client_login(host.cli, "alice", password, sizeof(password) - 1, &host.id) == CLIENT_CONN_BUSY);
    assert_locked(host.cli);
    destroy_client(host.cli);

    host = new_host();
    active_host = &host;
    buffer_pool_destroy(&host.cli->pool);
    assert(buffer_pool_init(&host.cli->pool, 256, 1, 4096, 1, 65536, 1) == 0);
    size_t caps[] = {256, 4096, 65536};
    uint8_t* held[3];
    for (size_t i = 0; i < 3; i++) {
        held[i] = buffer_pool_pop(&host.cli->pool, &caps[i]);
        assert(held[i]);
    }
    assert(client_login(host.cli, "alice", password, sizeof(password) - 1, &host.id) == CLIENT_ERR);
    assert_locked(host.cli);
    assert(host.cli->net.free_head == 1);
    for (size_t i = 0; i < 3; i++) assert(buffer_pool_push(&host.cli->pool, held[i], caps[i]) == 0);
    for (size_t i = 1; i < 3; i++) {
        held[i] = buffer_pool_pop(&host.cli->pool, &caps[i]);
        assert(held[i]);
    }
    assert(client_login(host.cli, "alice", password, sizeof(password) - 1, &host.id) == CLIENT_ERR);
    assert_locked(host.cli);
    assert(host.cli->pool.buckets[0].available == 1 && !host.calls);
    for (size_t i = 1; i < 3; i++) assert(buffer_pool_push(&host.cli->pool, held[i], caps[i]) == 0);
    begin(&host, password, sizeof(password) - 1);
    resolve(&host, blob, &identity.pub);
    assert(deliver_blob(&host, blob, 9) == CLIENT_PARSE_DONE);
    // Staging can fall back to heap when ciphertext and decrypt scratch occupy the pool.
    client_poll(host.cli);
    assert(deliver_directory(&host, false) == CLIENT_PARSE_DONE);
    LoginOperation* pending_login = host.cli->net.states[host.id].context;
    assert(pending_login && !pending_login->plaintext_pooled);
    assert(client_cancel_login(host.cli) == CLIENT_OK);
    assert_locked(host.cli);
    destroy_client(host.cli);
}

static void absent_directory(void) {
    for (int failure = 0; failure < 8; failure++) {
        Host host = new_host();
        host.retain = true;
        begin(&host, password, sizeof(password) - 1);
        resolve(&host, blob, &identity.pub);
        assert(deliver_blob(&host, blob, 11) == CLIENT_PARSE_DONE);
        client_return_buffer(host.cli, host.pending);
        host.pending = NULL;
        client_poll(host.cli);
        assert(host.directory_request && host.calls == 2);

        uint8_t reply[BLOB_GET_RESPONSE_SIZE + 1] = {0};
        size_t size = marshal_blob_get_response(
            reply, failure == 7 ? BLOB_GET_PENDING : BLOB_GET_NOT_FOUND
        );
        if (failure == 1) {
            reply[5] = 99; // Unknown status cannot mean an empty directory.
        } else if (failure == 2) {
            reply[3] = REQUEST_BLOB_PUT;
        } else if (failure == 3) {
            size--;
        } else if (failure == 4) {
            size++;
        } else if (failure == 5) {
            // Once blob delivery starts, a later NOT_FOUND must fail rather than erase it.
            uint8_t partial[HASH_SIZE + sizeof(uint64_t) + 1] = {0};
            uint64_t total = 64;
            memcpy(partial + HASH_SIZE, &total, sizeof(total));
            assert(test_parse_response(host.cli, host.id, partial, sizeof(partial)) == CLIENT_OK);
        }

        int result = test_parse_response(
            host.cli, host.id, failure == 6 ? NULL : reply, failure == 6 ? 0 : size
        );
        if (failure == 0) {
            assert(result == CLIENT_PARSE_DONE && !client_is_logged_in(host.cli));
            finish_contacts(&host);
            assert(!host.cli->feeds.items && !host.cli->feeds.directory.size);
            assert(memcmp(&host.cli->keys, &identity, sizeof(identity)) == 0);
        } else {
            assert(result < 0);
            if (failure == 7) {
                assert(result == CLIENT_PENDING);
            }
            assert_locked(host.cli);
        }
        assert(host.calls == (failure == 0 ? 6 : 2)); // Directory absence never queues a PUT.
        assert(!host.cli->net.states[host.id].context);
        client_return_buffer(host.cli, host.pending);
        destroy_client(host.cli);
    }
}

static void directory_failures(void) {
    for (int failure = 0; failure < 3; failure++) {
        Host host = new_host();
        begin(&host, password, sizeof(password) - 1);
        resolve(&host, blob, &identity.pub);
        assert(deliver_blob(&host, blob, 11) == CLIENT_PARSE_DONE);
        assert(!client_is_logged_in(host.cli));
        client_poll(host.cli);
        assert(host.directory_request);
        if (failure == 0) {
            assert(deliver_directory(&host, true) == CLIENT_ERR);
        } else if (failure == 1) {
            assert(client_request_failed(host.cli, host.id) == CLIENT_ERR);
        } else {
            assert(client_cancel_login(host.cli) == CLIENT_OK);
        }
        assert_locked(host.cli);

        begin(&host, password, sizeof(password) - 1);
        resolve(&host, blob, &identity.pub);
        assert(deliver_blob(&host, blob, 11) == CLIENT_PARSE_DONE);
        finish_login(&host);
        destroy_client(host.cli);
    }
}

static void retained_requests(void) {
    Host host = new_host();
    host.retain = true;
    begin(&host, password, sizeof(password) - 1);
    ContextID first = host.id;
    Buffer* request = host.pending;
    assert(context_release_send_buffer(&host.cli->net, first) == CLIENT_CONN_BUSY);
    uint8_t reply[ACCOUNT_RESPONSE_METADATA_SIZE];
    reply_metadata(reply, blob, &identity.pub);
    assert(test_parse_response(host.cli, first, reply, sizeof(reply)) == CLIENT_OK);
    memset(reply, 0, sizeof(reply));
    LoginOperation* login = host.cli->net.states[host.id].context;
    assert(host.calls == 1 && login->metadata_ready);
    assert(memcmp(request->b + 6, "alice", 5) == 0);
    ContextID retry;
    assert(client_login(
        host.cli, "alice", password, sizeof(password) - 1, &retry
    ) == CLIENT_CONN_BUSY);

    // All replies can arrive while the runtime still holds the outgoing buffer.
    assert(deliver_blob(&host, blob, 5) == CLIENT_PARSE_DONE);
    assert(host.calls == 1 && host.cli->net.states[first].state == CON_SENDING);
    client_poll(host.cli);
    assert(host.calls == 1);
    assert(memcmp(request->b + 6, "alice", 5) == 0);
    assert(host.cli->net.free_head != first);
    client_return_buffer(host.cli, request);
    assert(host.calls == 1 && host.cli->net.free_head != first);
    host.pending = NULL;
    finish_login(&host);
    assert(host.cli->net.free_head == first);
    destroy_client(host.cli);

    host = new_host();
    host.retain = true;
    begin(&host, password, sizeof(password) - 1);
    first = host.id;
    request = host.pending;
    assert(client_cancel_login(host.cli) == CLIENT_OK);
    assert_locked(host.cli);
    assert(memcmp(request->b + 6, "alice", 5) == 0);
    assert(host.cli->net.free_head != first);
    // A new login cannot reuse a context whose request is still held by the host.
    host.pending = NULL;
    begin(&host, password, sizeof(password) - 1);
    assert(host.id != first);
    client_return_buffer(host.cli, request);
    assert(host.cli->login_id == host.id);
    assert(client_cancel_login(host.cli) == CLIENT_OK);
    client_return_buffer(host.cli, host.pending);
    destroy_client(host.cli);
}

// Reach the first contact GET while keeping every outgoing buffer asynchronous.
static void begin_contact_pages(Host* host) {
    host->retain = true;
    begin(host, password, sizeof(password) - 1);
    resolve(host, blob, &identity.pub);
    assert(deliver_blob(host, blob, 11) == CLIENT_PARSE_DONE);
    client_return_buffer(host->cli, host->pending);
    host->pending = NULL;
    client_poll(host->cli);
    assert(host->directory_request);
    assert(deliver_directory(host, false) == CLIENT_PARSE_DONE);
    assert(!host->cli->feeds.directory.size && !host->cli->contacts.size);
    client_return_buffer(host->cli, host->pending);
    host->pending = NULL;
    client_poll(host->cli);
    assert(host->contact_request);
}

static void contact_failures(void) {
    for (int failure = 0; failure < 7; failure++) {
        Host host = new_host();
        begin_contact_pages(&host);
        assert(host.contact_page == 1);
        assert(deliver_contacts(&host, 1, 0) == CLIENT_PARSE_DONE);
        LoginOperation* login = host.cli->net.states[host.id].context;
        assert(login && login->contacts.size == 1);
        assert(!host.cli->contacts.size && !host.cli->feeds.directory.size);
        // A retained send buffer prevents the next GET until returned and polled.
        size_t calls = host.calls;
        client_poll(host.cli);
        assert(host.calls == calls);
        client_return_buffer(host.cli, host.pending);
        host.pending = NULL;
        client_poll(host.cli);
        assert(host.contact_page == 2 && host.calls == calls + 1);
        if (failure == 1) {
            uint8_t missing[BLOB_GET_RESPONSE_SIZE];
            marshal_blob_get_response(missing, BLOB_GET_NOT_FOUND);
            assert(test_parse_response(host.cli, host.id, missing, sizeof(missing)) == CLIENT_NOT_FOUND);
        } else if (failure == 5) {
            assert(client_cancel_login(host.cli) == CLIENT_OK);
        } else if (failure == 6) {
            assert(client_request_failed(host.cli, host.id) == CLIENT_ERR);
        } else {
            assert(deliver_contacts(&host, failure == 0 ? 3 : 2, failure) == CLIENT_ERR);
        }
        assert_locked(host.cli); // Discard both staged contacts and the staged directory.
        client_return_buffer(host.cli, host.pending);
        destroy_client(host.cli);
    }
}

static void contact_range_boundaries(void) {
    AccountHeader original = account_header;
    for (int scenario = 0; scenario < 7; scenario++) {
        account_header.first_contact_page = scenario == 2 ? UINT64_MAX : 0;
        account_header.current_contact_page = scenario == 2 ? UINT64_MAX : scenario == 4 ? 1 : 0;
        assert(encrypt_account_header(blob, "alice", password, sizeof(password) - 1,
                                      &account_header) == 0);
        Host host = new_host();
        begin_contact_pages(&host);
        int result;
        if (scenario == 0 || scenario == 4 || scenario == 6) {
            uint8_t missing[BLOB_GET_RESPONSE_SIZE];
            marshal_blob_get_response(
                missing, scenario == 6 ? BLOB_GET_PENDING : BLOB_GET_NOT_FOUND
            );
            result = test_parse_response(host.cli, host.id, missing, sizeof(missing));
        } else {
            int failure = scenario == 1 ? 6 : scenario == 3 ? 5 : scenario == 5 ? 2 : 0;
            result = deliver_contacts(&host, host.contact_page, failure);
        }
        if (scenario == 4 || scenario == 5 || scenario == 6) {
            assert(result < 0);
            if (scenario == 6) {
                assert(result == CLIENT_PENDING);
            }
            assert_locked(host.cli);
        } else {
            assert(result == CLIENT_PARSE_DONE && !client_is_logged_in(host.cli));
            finish_contacts(&host);
            assert(client_is_logged_in(host.cli));
            assert(host.cli->contacts.size == (scenario <= 1 ? 0 : 1));
            if (scenario == 2) {
                assert(host.cli->contacts.contacts[0].page_number == UINT64_MAX);
            } else if (scenario == 3) {
                assert(host.cli->contacts.contacts[0].issued_feed_permission_count == 4096);
            }
        }
        assert(!host.cli->net.states[host.id].context);
        client_return_buffer(host.cli, host.pending);
        destroy_client(host.cli);
    }
    account_header = original;
    assert(encrypt_account_header(blob, "alice", password, sizeof(password) - 1,
                                  &account_header) == 0);
}

static void pending_permissions_login(void) {
    Host host = new_host();
    host.pending_mode = 1;
    begin(&host, password, sizeof(password) - 1);
    resolve(&host, blob, &identity.pub);
    assert(deliver_blob(&host, blob, 11) == CLIENT_PARSE_DONE);
    finish_login(&host);
    assert(host.cli->pending_contacts.size == 1);
    assert(host.cli->pending_contacts.permissions[0].recipient.b[0] == 99);
    HashT hash = hash_perm(&host.cli->pending_contacts.permissions[0]);
    assert(valid_signature(&identity.pub, &host.cli->pending_contacts.permissions[0].signature, &hash));
    destroy_client(host.cli);

    host = new_host();
    begin_contact_pages(&host);
    for (uint64_t page = 1; page <= 3; page++) {
        assert(deliver_contacts(&host, page, 0) == CLIENT_PARSE_DONE);
        client_return_buffer(host.cli, host.pending);
        host.pending = NULL;
        client_poll(host.cli);
    }
    assert(host.pending_request && !client_is_logged_in(host.cli));
    assert(deliver_pending(&host, 2) == CLIENT_ERR);
    assert_locked(host.cli);
    client_return_buffer(host.cli, host.pending);
    destroy_client(host.cli);
}

static void authenticated_bad_record(uint8_t tag, uint8_t kind, bool invalid_pages) {
    uint8_t changed[ENCRYPTED_ACCOUNT_HEADER_SIZE];
    uint8_t plain[ACCOUNT_HEADER_SIZE] = {0}, ad[31];
    memcpy(changed, blob, sizeof(changed));
    size_t size;
    assert(marshal_account_header(plain, sizeof(plain), &size, &account_header) == 0);
    plain[3] = kind;
    if (invalid_pages) {
        plain[11] = 8; // First contact page exceeds current page 3.
    }

    uint8_t* stream_header = changed + ACCOUNT_KEY_ENVELOPE_SIZE;
    crypto_secretstream_xchacha20poly1305_state stream;
    assert(crypto_secretstream_xchacha20poly1305_init_push(
        &stream, stream_header, account_header.data_key.b
    ) == 0);
    memcpy(ad, stream_header, 24);
    ad[24] = 0;
    ad[25] = 5;
    memcpy(ad + 26, "alice", 5);
    assert(crypto_secretstream_xchacha20poly1305_push(
        &stream, stream_header + 24, NULL, plain, sizeof(plain), ad, sizeof(ad), tag
    ) == 0);

    KeyPair recovered = {0};
    AccountHeader data = {0};
    assert(decrypt_account_header(
        &data, &recovered, &identity.pub, "alice", password,
        sizeof(password) - 1, changed, sizeof(changed)
    ) == -1);
    assert(sodium_is_zero((const uint8_t*)&data, sizeof(data)));
    assert(sodium_is_zero((const uint8_t*)&recovered, sizeof(recovered)));
    sodium_memzero(&stream, sizeof(stream));
    sodium_memzero(plain, sizeof(plain));
}

static void authenticated_record_checks(void) {
    KeyPair recovered = {0};
    AccountHeader data = {0};
    uint8_t changed[ENCRYPTED_ACCOUNT_HEADER_SIZE];
    assert(decrypt_account_header(&data, &recovered, &identity.pub, "bob", password,
                        sizeof(password) - 1, blob, sizeof(blob)) == -1);
    const size_t offsets[] = {
        0, 2, 4, 8, 12, 20, 36, 60, 64,
        ACCOUNT_KEY_ENVELOPE_SIZE, ACCOUNT_KEY_ENVELOPE_SIZE + 24,
        ENCRYPTED_ACCOUNT_HEADER_SIZE - 1
    };
    for (size_t i = 0; i < sizeof(offsets) / sizeof(offsets[0]); i++) {
        size_t offset = offsets[i];
        memcpy(changed, blob, sizeof(blob));
        changed[offset] ^= 1;
        assert(decrypt_account_header(&data, &recovered, &identity.pub, "alice", password,
                            sizeof(password) - 1, changed, sizeof(changed)) == -1);
    }
    assert(sodium_is_zero((const uint8_t*)&recovered, sizeof(recovered)) && sodium_is_zero((const uint8_t*)&data, sizeof(data)));
    for (size_t size = 0; size < sizeof(blob); size++)
        assert(decrypt_account_header(&data, &recovered, &identity.pub, "alice", password,
                            sizeof(password) - 1, blob, size) == -1);

    // A correctly authenticated wrapped key still needs FINAL, just like the header record.
    uint8_t unlock_key[KEY_SIZE], ad[71];
    memcpy(changed, blob, sizeof(changed));
    assert(crypto_pwhash(
        unlock_key, sizeof(unlock_key), (const char*)password, sizeof(password) - 1,
        changed + 20, 2, 64 * 1024 * 1024, crypto_pwhash_ALG_ARGON2ID13
    ) == 0);
    crypto_secretstream_xchacha20poly1305_state stream;
    assert(crypto_secretstream_xchacha20poly1305_init_push(
        &stream, changed + 36, unlock_key
    ) == 0);
    memcpy(ad, changed, 64);
    ad[64] = 0;
    ad[65] = 5;
    memcpy(ad + 66, "alice", 5);
    assert(crypto_secretstream_xchacha20poly1305_push(
        &stream, changed + 64, NULL, account_header.data_key.b, KEY_SIZE,
        ad, sizeof(ad), crypto_secretstream_xchacha20poly1305_TAG_MESSAGE
    ) == 0);
    assert(decrypt_account_header(
        &data, &recovered, &identity.pub, "alice", password,
        sizeof(password) - 1, changed, sizeof(changed)
    ) == -1);
    sodium_memzero(unlock_key, sizeof(unlock_key));
    sodium_memzero(&stream, sizeof(stream));

    const uint8_t replacement[] = "replacement password";
    assert(encrypt_account_header(changed, "alice", replacement, sizeof(replacement) - 1, &account_header) == 0);
    assert(memcmp(changed + 20, blob + 20, 16) != 0);
    assert(memcmp(changed + 36, blob + 36, 24) != 0);
    // Password changes can replace only the wrapped key; the data-key header remains valid.
    memcpy(changed + ACCOUNT_KEY_ENVELOPE_SIZE, blob + ACCOUNT_KEY_ENVELOPE_SIZE,
           sizeof(changed) - ACCOUNT_KEY_ENVELOPE_SIZE);
    assert(decrypt_account_header(&data, &recovered, &identity.pub, "alice", password,
                        sizeof(password) - 1, changed, sizeof(changed)) == -1);
    assert(decrypt_account_header(&data, &recovered, &identity.pub, "alice", replacement,
                        sizeof(replacement) - 1, changed, sizeof(changed)) == 0);
    assert(memcmp(&recovered, &identity, sizeof(identity)) == 0);
    assert(memcmp(&data, &account_header, sizeof(data)) == 0);
    sodium_memzero(&recovered, sizeof(recovered));
    sodium_memzero(&data, sizeof(data));
}

static void header_updates_without_password(void) {
    Host host = new_host();
    host.synchronous = true;
    active_host = &host;
    assert(client_login(
        host.cli, "alice", password, sizeof(password) - 1, &host.id
    ) == CLIENT_OK);
    finish_login(&host);
    assert(strcmp(host.cli->username, "alice") == 0);
    assert(memcmp(host.cli->account_key_envelope, blob, ACCOUNT_KEY_ENVELOPE_SIZE) == 0);

    AccountHeader updated = host.cli->account;
    updated.current_contact_page++;
    uint8_t changed[ENCRYPTED_ACCOUNT_HEADER_SIZE];
    assert(rewrite_account_header(
        changed, host.cli->username, host.cli->account_key_envelope, &updated
    ) == 0);
    assert(memcmp(changed, blob, ACCOUNT_KEY_ENVELOPE_SIZE) == 0);
    assert(memcmp(changed + ACCOUNT_KEY_ENVELOPE_SIZE, blob + ACCOUNT_KEY_ENVELOPE_SIZE,
                  sizeof(changed) - ACCOUNT_KEY_ENVELOPE_SIZE) != 0);

    AccountHeader recovered = {0};
    KeyPair keys = {0};
    assert(decrypt_account_header(
        &recovered, &keys, &identity.pub, "alice", password,
        sizeof(password) - 1, changed, sizeof(changed)
    ) == 0);
    assert(memcmp(&recovered, &updated, sizeof(updated)) == 0);
    assert(memcmp(&keys, &identity, sizeof(identity)) == 0);

    // An in-place rewrite retains the same key envelope; invalid fields leave all bytes unchanged.
    assert(rewrite_account_header(changed, "alice", changed, &updated) == 0);
    uint8_t before[sizeof(changed)];
    memcpy(before, changed, sizeof(before));
    updated.first_contact_page = updated.current_contact_page + 1;
    assert(rewrite_account_header(changed, "alice", changed, &updated) == -1);
    assert(memcmp(changed, before, sizeof(changed)) == 0);

    // A wrapped key from another account cannot unlock this header.
    updated = account_header;
    updated.data_key.b[0] ^= 1;
    uint8_t other[sizeof(changed)];
    assert(encrypt_account_header(
        other, "alice", password, sizeof(password) - 1, &updated
    ) == 0);
    memcpy(changed, other, ACCOUNT_KEY_ENVELOPE_SIZE);
    assert(decrypt_account_header(
        &recovered, &keys, &identity.pub, "alice", password,
        sizeof(password) - 1, changed, sizeof(changed)
    ) == -1);
    sodium_memzero(&recovered, sizeof(recovered));
    sodium_memzero(&keys, sizeof(keys));
    destroy_client(host.cli);
}

static void synchronous_transport(void) {
    Host host = new_host();
    host.synchronous = true;
    active_host = &host;
    assert(client_login(host.cli, "alice", password, sizeof(password) - 1, &host.id) == CLIENT_OK);
    finish_login(&host);
    assert(client_is_logged_in(host.cli) && host.calls == 6);
    destroy_client(host.cli);
    host = new_host();
    host.synchronous = true;
    active_host = &host;
    const uint8_t wrong[] = "wrong password";
    assert(client_login(host.cli, "alice", wrong, sizeof(wrong) - 1, &host.id) == CLIENT_ERR);
    assert_locked(host.cli);
    assert(host.response == CLIENT_ERR);
    destroy_client(host.cli);
}

static void failed_header_outputs(void) {
    AccountHeader header;
    KeyPair keys;
    memset(&header, 0xa5, sizeof(header));
    memset(&keys, 0xa5, sizeof(keys));
    AccountHeader before = header;
    KeyPair keys_before = keys;

    const uint8_t wrong[] = "wrong password";
    assert(decrypt_account_header(&header, &keys, &identity.pub, "alice", wrong,
        sizeof(wrong) - 1, blob, sizeof(blob)) == -1);
    assert(memcmp(&header, &before, sizeof(header)) == 0);
    assert(memcmp(&keys, &keys_before, sizeof(keys)) == 0);

    Key another_account = identity.pub;
    another_account.b[0] ^= 1;
    assert(decrypt_account_header(&header, &keys, &another_account, "alice", password,
        sizeof(password) - 1, blob, sizeof(blob)) == -1);
    assert(memcmp(&header, &before, sizeof(header)) == 0);
    assert(memcmp(&keys, &keys_before, sizeof(keys)) == 0);

    uint8_t out[ENCRYPTED_ACCOUNT_HEADER_SIZE];
    memset(out, 0xa5, sizeof(out));
    header = account_header;
    header.first_contact_page = header.current_contact_page + 1;
    assert(encrypt_account_header(out, "alice", password, sizeof(password) - 1, &header) == -1);
    for (size_t i = 0; i < sizeof(out); i++) {
        assert(out[i] == 0xa5);
    }

    assert(encrypt_account_header(out, "alice", password, sizeof(password) - 1, NULL) == -1);
    assert(decrypt_account_header(NULL, &keys, &identity.pub, "alice", password,
        sizeof(password) - 1, blob, sizeof(blob)) == -1);
    assert(decrypt_account_header(&header, NULL, &identity.pub, "alice", password,
        sizeof(password) - 1, blob, sizeof(blob)) == -1);
}

int main(void) {
    assert(sodium_init() >= 0);
    uint8_t seed[32] = {1, 2, 3};
    assert(crypto_sign_seed_keypair(identity.pub.b, identity.priv.b, seed) == 0);
    memset(owner_key.b, 0xa5, KEY_SIZE);
    account_header.first_contact_page = 1;
    account_header.current_contact_page = 3;
    memset(account_header.inbox_head_locator.b, 0xcc, HASH_SIZE);
    memcpy(account_header.signing_seed.b, seed, sizeof(seed));
    account_header.data_key = owner_key;
    assert(encrypt_account_header(blob, "alice", password, sizeof(password) - 1, &account_header) == 0);
    password_stays_local();
    success_and_retry();
    failures_and_cleanup();
    exhausted_resources();
    authenticated_record_checks();
    failed_header_outputs();
    authenticated_bad_record(crypto_secretstream_xchacha20poly1305_TAG_MESSAGE, 2, false);
    authenticated_bad_record(crypto_secretstream_xchacha20poly1305_TAG_FINAL, 99, false);
    authenticated_bad_record(crypto_secretstream_xchacha20poly1305_TAG_FINAL, 2, true);
    synchronous_transport();
    header_updates_without_password();
    retained_requests();
    directory_failures();
    absent_directory();
    contact_failures();
    contact_range_boundaries();
    pending_permissions_login();
    sodium_memzero(&identity, sizeof(identity));
    sodium_memzero(&owner_key, sizeof(owner_key));
    sodium_memzero(&account_header, sizeof(account_header));
    return 0;
}
