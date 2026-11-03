/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "response_test.h"
#include "client.h"
#include "feed/permission_register.h"
#include "feed/invitation_prepare.h"
#include "contacts/contact_page_requests.h"
#include "contacts/contact_page_codec.h"
#include "permissions/permission.h"
#include "crypto/encrypted_blob.h"
#include "networking/context.h"
#include "sz_common/crypto.h"
#include "sz_common/hash.h"
#include <stdlib.h>
#include <sodium.h>

static KeyPair alice;
static struct {
    RequestKind kind;
    Buffer* pending;
    Buffer ciphertext;
    HashT hash;
    bool ended;
} requests[MAX_CONNS];
static size_t uploads, registrations, callbacks;
static int completion;
static bool reject_begin;

int request_begin(struct Client* cli, ContextID id) {
    (void)cli;
    assert(!requests[id].pending);
    free(requests[id].ciphertext.b);
    memset(&requests[id], 0, sizeof(requests[id]));
    return reject_begin ? CLIENT_ERR : CLIENT_OK;
}

int request_write(struct Client* cli, ContextID id, Buffer* buffer) {
    assert(!requests[id].pending && buffer == &cli->net.send_buffers[id]);
    if (!requests[id].kind) {
        HashT hash;
        Request request = {.data.hash_batch = {.hashes = &hash, .capacity = 1}};
        assert(parse_request(&request, buffer->b, buffer->size) == 0);
        requests[id].kind = request.kind;
        if (request.kind == REQUEST_NEW_PERMISSIONS) {
            assert(request.data.hash_batch.count == 1 && valid_hash_batch_request(&request));
            assert(memcmp(request.data.hash_batch.owner.b, cli->keys.pub.b, KEY_SIZE) == 0);
            requests[id].hash = hash;
            registrations++;
        } else {
            assert(request.kind == REQUEST_BLOB_PUT && verify_blob_request_signature(&request));
            HashT label;
            contact_page_label(&label, 4); // Existing contact's page, independent of the current page.
            assert(hash_is_equal(&label, &request.data.blob.label));
            requests[id].hash = request.data.blob.ciphertext_hash;
            requests[id].ciphertext.cap = (uint32_t)request.data.blob.ciphertext_size;
            requests[id].ciphertext.b = malloc(requests[id].ciphertext.cap);
            assert(requests[id].ciphertext.b);
            uploads++;
        }
    } else {
        Buffer* ciphertext = &requests[id].ciphertext;
        assert(buffer->size <= ciphertext->cap - ciphertext->size);
        memcpy(ciphertext->b + ciphertext->size, buffer->b, buffer->size);
        ciphertext->size += buffer->size;
    }
    requests[id].pending = buffer;
    return CLIENT_OK;
}

int request_end(struct Client* cli, ContextID id) {
    (void)cli;
    if (requests[id].kind == REQUEST_BLOB_PUT) {
        Buffer* ciphertext = &requests[id].ciphertext;
        assert(ciphertext->size == ciphertext->cap);
        Hasher hasher = new_hasher();
        hash_update(&hasher, ciphertext->b, ciphertext->size);
        HashT hash = hash_finalize(&hasher);
        assert(hash_is_equal(&hash, &requests[id].hash));
    }
    requests[id].ended = true;
    return CLIENT_OK;
}

void request_abort(struct Client* cli, ContextID id) {
    (void)cli;
    (void)id;
}

static void return_pending(struct Client* cli, ContextID id) {
    Buffer* buffer = requests[id].pending;
    requests[id].pending = NULL;
    if (buffer) {
        client_return_buffer(cli, buffer);
    }
}

static void drive_request(struct Client* cli, ContextID id) {
    requests[id].ended = false;
    for (size_t step = 0; step < 10 && !requests[id].ended; step++) {
        client_poll(cli);
        if (cli->net.states[id].state == CON_DEAD) {
            return;
        }
        if (!requests[id].ended) {
            return_pending(cli, id);
        }
    }
    assert(requests[id].ended);
}

static void acknowledge(struct Client* cli, ContextID id, bool accepted) {
    uint8_t reply[6];
    if (requests[id].kind == REQUEST_BLOB_PUT) {
        marshal_blob_put_response(reply, accepted ? BLOB_PUT_STORED : BLOB_PUT_REJECTED);
    } else {
        marshal_hash_batch_response(reply, REQUEST_NEW_PERMISSIONS,
            accepted ? HASH_BATCH_APPLIED : HASH_BATCH_REJECTED);
    }
    assert(test_parse_response(cli, id, reply, sizeof(reply)) ==
           (accepted ? CLIENT_PARSE_DONE : CLIENT_ERR));
}

static void registered(
    struct Client* cli, FeedPermissionRegistration* registration, int result, void* context
) {
    (void)cli;
    assert(context == &callbacks && !registration->request && !registration->saving);
    callbacks++;
    completion = result;
}

static struct Client* setup(void) {
    memset(requests, 0, sizeof(requests));
    uploads = registrations = callbacks = 0;
    completion = CLIENT_OK;
    reject_begin = false;
    struct Client* cli = init_client(0);
    assert(cli && new_keypair(&cli->keys) == 0);
    cli->logged_in = true;
    cli->account.data_key = (Key){{9}};
    cli->account.current_contact_page = 9;
    cli->contacts.contacts = calloc(1, sizeof(Contact));
    assert(cli->contacts.contacts);
    cli->contacts.size = 1;
    Contact* contact = cli->contacts.contacts;
    contact->public_key = alice.pub;
    contact->page_number = 4;
    contact->name = malloc(6);
    assert(contact->name);
    memcpy(contact->name, "Alice", 6);
    contact->name_size = 5;
    assert(create_contact_permission(&contact->received_permission, &alice, &cli->keys.pub) == 0);
    Perm issued;
    assert(create_contact_permission(&issued, &cli->keys, &alice.pub) == 0);
    contact->issued_contact_permission_hash = hash_perm(&issued);
    contact->issued_feed_permission_hashes = calloc(2, sizeof(HashT));
    assert(contact->issued_feed_permission_hashes);
    contact->issued_feed_permission_count = 2;
    contact->issued_feed_permission_hashes[0].b[0] = 11;
    contact->issued_feed_permission_hashes[1].b[0] = 12;

    FeedDirectory directory = {.entries = calloc(2, sizeof(FeedDirectoryEntry)), .size = 2};
    assert(directory.entries);
    directory.entries[0].id = (HashT){{8}};
    directory.entries[1].id = (HashT){{9}};
    assert(feed_collection_load(&cli->feeds, &directory) == 0);
    return cli;
}

static void destroy(struct Client* cli) {
    for (ContextID id = 1; id < MAX_CONNS; id++) {
        return_pending(cli, id);
        free(requests[id].ciphertext.b);
    }
    for (size_t i = 0; i < BUFFER_BUCKETS; i++) {
        assert(cli->pool.buckets[i].available == cli->pool.buckets[i].capacity);
    }
    destroy_client(cli);
}

static FeedInvitation invitation_for(struct Client* cli) {
    // Only preparation is exercised here; the sender borrows this small metadata fixture.
    Contact contact = {.public_key = cli->keys.pub,
        .issued_contact_permission_hash = hash_perm(&cli->contacts.contacts[0].received_permission)};
    Feed feed = {.id = {{7}}};
    FeedDirectoryEntry entry = {.id = feed.id};
    struct Client sender = {.keys = alice, .logged_in = true,
        .contacts = {.contacts = &contact, .size = 1},
        .feeds = {.items = &feed, .directory = {.entries = &entry, .size = 1}}};
    FeedInvitation invitation;
    assert(feed_invitation_prepare(&sender, &invitation, &feed.id, &cli->keys.pub, 100, 1000) == CLIENT_OK);
    return invitation;
}

static Perm invitation_reply(struct Client* cli) {
    FeedInvitation invitation = invitation_for(cli);
    HashT destination = {{8}};
    Perm permission;
    assert(feed_invitation_reply_prepare(cli, &permission, &invitation, &destination, 100) == CLIENT_OK);

    Key rx, tx;
    assert(auth_session_keys(&rx, &tx, &alice, &cli->keys.pub, false) == 0);
    FeedInvitationBody opened;
    HashT decoded;
    assert(open_feed_invitation_reply(&decoded, &permission, &invitation, &alice.pub,
        &opened, 100, &tx, &rx) == FEED_INVITATION_OK);
    assert(hash_is_equal(&decoded, &destination));
    assert(opened.source_feed_id.b[0] == 7);
    HashT contact_hash = hash_perm(&cli->contacts.contacts[0].received_permission);
    assert(hash_is_equal(&opened.contact_hash, &contact_hash));
    assert(hash_is_equal(&permission.contact_hash,
        &cli->contacts.contacts[0].issued_contact_permission_hash));
    sodium_memzero(&rx, sizeof(rx));
    sodium_memzero(&tx, sizeof(tx));
    return permission;
}

static void check_saved_contact(struct Client* cli, ContextID id, const HashT* hash) {
    Buffer* ciphertext = &requests[id].ciphertext;
    uint8_t* bytes = malloc(ciphertext->size);
    assert(bytes);
    memcpy(bytes, ciphertext->b, ciphertext->size);
    BlobCrypt crypto = {0};
    assert(decrypt_blob_header(&crypto, bytes, ENCRYPTED_BLOB_HEADER_SIZE,
        &cli->account.data_key) == 0);
    Buffer page = {bytes + ENCRYPTED_BLOB_HEADER_SIZE,
        ciphertext->size - ENCRYPTED_BLOB_HEADER_SIZE, ciphertext->size - ENCRYPTED_BLOB_HEADER_SIZE};
    assert(decrypt_blob_chunk(&crypto, &page, true) == 0);
    ContactList saved = {0};
    uint64_t number;
    assert(parse_contact_page(&saved, &number, page.b, page.size, &cli->keys.pub) == 0);
    assert(number == 4 && saved.size == 1);
    Contact* contact = saved.contacts;
    assert(strcmp(contact->name, "Alice") == 0 && contact->issued_feed_permission_count == 3);
    assert(contact->issued_feed_permission_hashes[0].b[0] == 11);
    assert(contact->issued_feed_permission_hashes[1].b[0] == 12);
    assert(hash_is_equal(hash, &contact->issued_feed_permission_hashes[2]));
    contact_list_destroy(&saved);
    free(bytes);
}

static void saved_before_registration(void) {
    struct Client* cli = setup();
    Perm permission = invitation_reply(cli), original = permission;
    FeedPermissionRegistration registration = {0};
    assert(feed_permission_register(cli, &registration, &permission, registered, &callbacks) == CLIENT_OK);
    ContextID saving = registration.request;
    HashT hash = hash_perm(&permission);
    assert(registration.saving && !uploads && !registrations && !callbacks);
    assert(feed_permission_register(cli, &registration, &permission, registered, &callbacks) ==
           CLIENT_CONN_BUSY);
    memset(&permission, 0, sizeof(permission)); // No caller bytes are borrowed by the asynchronous steps.
    drive_request(cli, saving);
    check_saved_contact(cli, saving, &hash);
    assert(cli->contacts.contacts[0].issued_feed_permission_count == 2 && !registrations);
    acknowledge(cli, saving, true);
    assert(!registration.saving && registration.request && registration.request != saving);
    assert(cli->net.states[saving].state == CON_CLOSING); // The host still owns its send copy.
    assert(cli->contacts.contacts[0].issued_feed_permission_count == 3 && !callbacks);
    return_pending(cli, saving);
    ContextID registering = registration.request;
    drive_request(cli, registering);
    assert(hash_is_equal(&hash, &requests[registering].hash));
    acknowledge(cli, registering, true);
    assert(callbacks == 1 && completion == CLIENT_PARSE_DONE);
    return_pending(cli, registering);

    // A repeated registration neither rewrites the contact nor duplicates its retained hash.
    assert(feed_permission_register(cli, &registration, &original, registered, &callbacks) == CLIENT_OK);
    assert(!registration.saving);
    registering = registration.request;
    drive_request(cli, registering);
    acknowledge(cli, registering, true);
    return_pending(cli, registering);
    assert(uploads == 1 && registrations == 2 && callbacks == 2);
    assert(cli->contacts.contacts[0].issued_feed_permission_count == 3);

    // Another FEED permission for the same person has its own independently revocable identity.
    Perm another = invitation_reply(cli);
    assert(feed_permission_register(cli, &registration, &another, registered, &callbacks) == CLIENT_OK);
    saving = registration.request;
    drive_request(cli, saving);
    acknowledge(cli, saving, true);
    return_pending(cli, saving);
    registering = registration.request;
    drive_request(cli, registering);
    hash = hash_perm(&another);
    assert(hash_is_equal(&hash, &requests[registering].hash));
    acknowledge(cli, registering, true);
    return_pending(cli, registering);
    assert(uploads == 2 && registrations == 3 && callbacks == 3);
    assert(cli->contacts.contacts[0].issued_feed_permission_count == 4);
    destroy(cli);
}

static void failed_attempts(void) {
    for (int stage = 0; stage < 2; stage++) {
        for (int failure = 0; failure < 3; failure++) {
            struct Client* cli = setup();
            Perm permission = invitation_reply(cli);
            FeedPermissionRegistration registration = {0};
            assert(feed_permission_register(cli, &registration, &permission,
                registered, &callbacks) == CLIENT_OK);
            ContextID id = registration.request;
            if (stage) {
                drive_request(cli, id);
                acknowledge(cli, id, true);
                return_pending(cli, id);
                id = registration.request;
            }
            reject_begin = failure == 2;
            drive_request(cli, id);
            if (failure == 0) {
                acknowledge(cli, id, false);
            } else if (failure == 1) {
                assert(client_cancel_request(cli, id) == CLIENT_OK);
            }
            return_pending(cli, id);
            assert(callbacks == 1 && completion == CLIENT_ERR && !registration.request);
            assert(cli->contacts.contacts[0].issued_feed_permission_count == (stage ? 3 : 2));
            assert(registrations == (stage && failure != 2 ? 1 : 0));

            reject_begin = false;
            assert(feed_permission_register(cli, &registration, &permission,
                registered, &callbacks) == CLIENT_OK);
            id = registration.request;
            drive_request(cli, id);
            if (!stage) {
                acknowledge(cli, id, true);
                return_pending(cli, id);
                id = registration.request;
                drive_request(cli, id);
            }
            HashT hash = hash_perm(&permission);
            assert(hash_is_equal(&hash, &requests[id].hash));
            acknowledge(cli, id, true);
            return_pending(cli, id);
            assert(callbacks == 2 && completion == CLIENT_PARSE_DONE);
            assert(cli->contacts.contacts[0].issued_feed_permission_count == 3);
            destroy(cli);
        }
    }
}

static void invalid_permissions(void) {
    struct Client* cli = setup();
    Perm valid = invitation_reply(cli);
    FeedPermissionRegistration registration = {0};
    for (int field = 0; field < 4; field++) {
        Perm changed = valid;
        if (field == 0) {
            changed.kind = PERMISSION_CONTACT;
        } else if (field == 1) {
            changed.giver = alice.pub;
        } else if (field == 2) {
            changed.recipient.b[0] ^= 1;
        } else {
            changed.signature.b[0] ^= 1;
        }
        assert(feed_permission_register(cli, &registration, &changed, registered, &callbacks) == CLIENT_ERR);
        assert(!registration.request && !uploads && !registrations && !callbacks);
        assert(cli->contacts.contacts[0].issued_feed_permission_count == 2);
    }
    destroy(cli);
}

static void no_registration_slot(void) {
    struct Client* cli = setup();
    Perm permission = invitation_reply(cli);
    FeedPermissionRegistration registration = {0};
    assert(feed_permission_register(cli, &registration, &permission, registered, &callbacks) == CLIENT_OK);
    ContextID saving = registration.request;
    drive_request(cli, saving);

    ContextID held[MAX_CONNS];
    size_t count = 0;
    for (ContextID id; valid_id(id = networker_new_context(&cli->net));) {
        held[count++] = id;
    }
    acknowledge(cli, saving, true);
    return_pending(cli, saving);
    assert(callbacks == 1 && completion == CLIENT_CONN_BUSY && !registration.request);
    assert(cli->contacts.contacts[0].issued_feed_permission_count == 3 && !registrations);
    for (size_t i = 0; i < count; i++) {
        networker_close_context(&cli->net, held[i]);
    }

    assert(feed_permission_register(cli, &registration, &permission, registered, &callbacks) == CLIENT_OK);
    assert(!registration.saving); // The acknowledged contact does not need another upload.
    ContextID id = registration.request;
    drive_request(cli, id);
    acknowledge(cli, id, true);
    return_pending(cli, id);
    assert(uploads == 1 && registrations == 1 && callbacks == 2 && completion == CLIENT_PARSE_DONE);
    destroy(cli);
}

static void rejected_invitations(void) {
    for (int reason = 0; reason < 8; reason++) {
        struct Client* cli = setup();
        FeedInvitation invitation = invitation_for(cli);
        HashT destination = {{8}};
        uint64_t now = 999;
        int expected = CLIENT_DENIED;
        if (reason == 0) {
            contact_list_destroy(&cli->contacts);
        } else if (reason == 1) {
            feed_collection_destroy(&cli->feeds);
        } else if (reason == 2) {
            // Alice has the same identity but gave us a fresh CONTACT permission after re-adding.
            assert(create_contact_permission(&cli->contacts.contacts[0].received_permission,
                &alice, &cli->keys.pub) == 0);
        } else if (reason == 3) {
            now = 1000;
        } else if (reason == 4) {
            invitation.signature.b[0] ^= 1;
            expected = CLIENT_ERR;
        } else if (reason == 5) {
            invitation.recipient.b[0] ^= 1;
            expected = CLIENT_ERR;
        } else if (reason == 6) {
            invitation.data[0] ^= 1;
            HashT hash = hash_feed_invitation(&invitation);
            assert(sign_hash(&alice.priv, &invitation.signature, &hash) == 0);
            expected = CLIENT_ERR;
        } else {
            cli->logged_in = false;
            expected = CLIENT_ERR;
        }

        Perm output;
        memset(&output, 0xa5, sizeof(output));
        Perm before = output;
        assert(feed_invitation_reply_prepare(cli, &output, &invitation, &destination, now) == expected);
        assert(memcmp(&output, &before, sizeof(output)) == 0);
        assert(!uploads && !registrations && !callbacks);
        destroy(cli);
    }
}

static void selected_destination(void) {
    struct Client* cli = setup();
    FeedInvitation invitation = invitation_for(cli);
    Perm permissions[2];
    Key rx, tx;
    assert(auth_session_keys(&rx, &tx, &alice, &cli->keys.pub, false) == 0);
    for (size_t i = 0; i < 2; i++) {
        HashT destination = {{(uint8_t)(8 + i)}}, decoded;
        assert(feed_invitation_reply_prepare(cli, &permissions[i], &invitation,
            &destination, 999) == CLIENT_OK);
        FeedInvitationBody opened;
        assert(open_feed_invitation_reply(&decoded, &permissions[i], &invitation,
            &alice.pub, &opened, 999, &tx, &rx) == FEED_INVITATION_OK);
        assert(hash_is_equal(&decoded, &destination));
        assert(opened.source_feed_id.b[0] == 7);
    }
    HashT first = hash_perm(&permissions[0]), second = hash_perm(&permissions[1]);
    assert(!hash_is_equal(&first, &second)); // One invitation can target two chosen local feeds.
    assert(!uploads && !registrations && !callbacks);
    sodium_memzero(&rx, sizeof(rx));
    sodium_memzero(&tx, sizeof(tx));
    destroy(cli);
}

static void prepared_invitations(void) {
    struct Client* cli = setup();
    Contact* contact = cli->contacts.contacts;
    Key rx, tx;
    assert(auth_session_keys(&rx, &tx, &alice, &cli->keys.pub, true) == 0);
    FeedInvitation invitations[2];
    for (size_t i = 0; i < 2; i++) {
        HashT source = {{(uint8_t)(8 + i)}};
        assert(feed_invitation_prepare(cli, &invitations[i], &source, &alice.pub, 999, 1000) == CLIENT_OK);
        assert(invitations[i].expires_at == 1000);
        FeedInvitationBody opened;
        assert(open_feed_invitation(&opened, &invitations[i], &cli->keys.pub,
            &alice.pub, 999, &rx) == FEED_INVITATION_OK);
        assert(hash_is_equal(&opened.source_feed_id, &source));
        assert(hash_is_equal(&opened.contact_hash, &contact->issued_contact_permission_hash));
    }
    HashT first = hash_feed_invitation(&invitations[0]);
    HashT second = hash_feed_invitation(&invitations[1]);
    assert(!hash_is_equal(&first, &second));

    // A newly issued CONTACT permission supplies the binding for the next invitation.
    Perm renewed;
    assert(create_contact_permission(&renewed, &cli->keys, &alice.pub) == 0);
    contact->issued_contact_permission_hash = hash_perm(&renewed);
    HashT source = {{8}};
    FeedInvitation invitation;
    assert(feed_invitation_prepare(cli, &invitation, &source, &alice.pub, 999, 1000) == CLIENT_OK);
    FeedInvitationBody opened;
    assert(open_feed_invitation(&opened, &invitation, &cli->keys.pub,
        &alice.pub, 999, &rx) == FEED_INVITATION_OK);
    assert(hash_is_equal(&opened.contact_hash, &contact->issued_contact_permission_hash));
    assert(contact->issued_feed_permission_count == 2 && !cli->pending_contacts.size);
    assert(!uploads && !registrations && !callbacks);
    sodium_memzero(&rx, sizeof(rx));
    sodium_memzero(&tx, sizeof(tx));
    destroy(cli);
}

static void replaced_contact_permission(void) {
    struct Client* cli = setup();
    Perm old = invitation_reply(cli);
    Contact* contact = cli->contacts.contacts;
    HashT old_hash = hash_perm(&old);
    contact->issued_feed_permission_hashes[0] = old_hash;

    Perm renewed;
    assert(create_contact_permission(&renewed, &cli->keys, &alice.pub) == 0);
    contact->issued_contact_permission_hash = hash_perm(&renewed);
    assert(!hash_is_equal(&old.contact_hash, &contact->issued_contact_permission_hash));
    assert(valid_signature(&cli->keys.pub, &old.signature, &old_hash));

    // Even the retry path must deny an old child after its CONTACT permission is replaced.
    FeedPermissionRegistration registration = {0};
    assert(feed_permission_register(cli, &registration, &old, registered, &callbacks) == CLIENT_DENIED);
    assert(!registration.request && !uploads && !registrations && !callbacks);

    Perm fresh = invitation_reply(cli);
    assert(hash_is_equal(&fresh.contact_hash, &contact->issued_contact_permission_hash));
    HashT fresh_hash = hash_perm(&fresh);
    assert(!hash_is_equal(&fresh_hash, &old_hash));
    assert(feed_permission_register(cli, &registration, &fresh, registered, &callbacks) == CLIENT_OK);
    assert(client_cancel_request(cli, registration.request) == CLIENT_OK);
    assert(callbacks == 1 && completion == CLIENT_ERR);
    destroy(cli);
}

static void rejected_preparations(void) {
    for (int reason = 0; reason < 7; reason++) {
        struct Client* cli = setup();
        HashT source = {{8}};
        Key recipient = alice.pub;
        uint64_t now = 999, deadline = 1000;
        int expected = CLIENT_DENIED;
        if (reason == 0) {
            now = deadline;
        } else if (reason == 1) {
            deadline = now - 1;
        } else if (reason == 2) {
            source.b[0] = 10;
        } else if (reason == 3) {
            contact_list_destroy(&cli->contacts);
        } else if (reason == 4) {
            cli->logged_in = false;
            expected = CLIENT_ERR;
        } else if (reason == 5) {
            recipient = (Key){0}; // A known contact with an unusable peer key cannot derive encryption keys.
            cli->contacts.contacts[0].public_key = recipient;
            expected = CLIENT_ERR;
        } else {
            recipient.b[0] ^= 1;
        }
        FeedInvitation output;
        memset(&output, 0xa5, sizeof(output));
        FeedInvitation before = output;
        assert(feed_invitation_prepare(cli, &output, &source, &recipient, now, deadline) == expected);
        assert(memcmp(&output, &before, sizeof(output)) == 0);
        assert(!uploads && !registrations && !callbacks && !cli->pending_contacts.size);
        destroy(cli);
    }
}

int main(void) {
    assert(new_keypair(&alice) == 0);
    saved_before_registration();
    failed_attempts();
    invalid_permissions();
    no_registration_slot();
    rejected_invitations();
    selected_destination();
    prepared_invitations();
    replaced_contact_permission();
    rejected_preparations();
    return 0;
}
