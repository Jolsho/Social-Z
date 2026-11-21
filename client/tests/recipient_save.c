/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "response_test.h"
#include "client.h"
#include "feed/recipient_save.h"
#include "feed/recipient_page_requests.h"
#include "feed/invitation.h"
#include "inbox/inbox_requests.h"
#include "permissions/permission.h"
#include "crypto/encrypted_blob_reader.h"
#include "sz_common/crypto.h"
#include "sz_common/hash.h"
#include <sodium.h>
#include <stdlib.h>

static const HashT feed_id = {{1}};
static KeyPair bob, carol;
static struct {
    Request request;
    Buffer* pending;
    Buffer ciphertext;
    bool ended, reject_begin;
    uint64_t page_number;
    uint64_t now;
    ContextID id;
    size_t requests, callbacks;
    int result;
} host;

int request_begin(struct Client* cli, ContextID id) {
    (void)cli;
    assert(!host.pending);
    free(host.ciphertext.b);
    host.ciphertext = (Buffer){0};
    host.request = (Request){0};
    host.ended = false;
    host.id = id;
    host.requests++;
    return host.reject_begin ? CLIENT_ERR : CLIENT_OK;
}

int request_write(struct Client* cli, ContextID id, Buffer* buffer) {
    assert(!host.pending && buffer == &cli->net.send_buffers[id]);
    if (!host.request.kind) {
        assert(parse_request(&host.request, buffer->b, buffer->size) == 0);
        if (host.request.kind == REQUEST_INBOX_GET) {
            assert(verify_inbox_request_signature(&host.request));
            assert(memcmp(host.request.data.inbox.owner.b, cli->keys.pub.b, KEY_SIZE) == 0);
            host.pending = buffer;
            return CLIENT_OK;
        }
        assert(memcmp(host.request.data.blob.owner.b, cli->keys.pub.b, KEY_SIZE) == 0);
        HashT label;
        recipient_page_label(&label, &feed_id, host.page_number);
        assert(hash_is_equal(&label, &host.request.data.blob.label));
        if (host.request.kind == REQUEST_BLOB_PUT) {
            assert(verify_blob_request_signature(&host.request));
            host.ciphertext.cap = (uint32_t)host.request.data.blob.ciphertext_size;
            host.ciphertext.b = malloc(host.ciphertext.cap);
            assert(host.ciphertext.b);
        } else {
            assert(host.request.kind == REQUEST_BLOB_GET);
        }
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
    if (host.request.kind != REQUEST_BLOB_PUT) {
        host.ended = true;
        return CLIENT_OK;
    }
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

static void return_pending(struct Client* cli) {
    if (host.pending) {
        Buffer* buffer = host.pending;
        host.pending = NULL;
        client_return_buffer(cli, buffer);
    }
}

static void saved(struct Client* cli, ContextID id, int result, void* context) {
    assert(context == &host && cli->net.states[id].state == CON_CLOSING);
    host.callbacks++;
    host.result = result;
}

static struct Client* setup(void) {
    memset(&host, 0, sizeof(host));
    struct Client* cli = init_client(0);
    assert(cli && new_keypair(&cli->keys) == 0);
    cli->logged_in = true;
    cli->account.data_key = (Key){{9}};
    cli->contacts.contacts = calloc(2, sizeof(Contact));
    assert(cli->contacts.contacts);
    cli->contacts.size = 2;
    cli->contacts.contacts[0].public_key = bob.pub;
    cli->contacts.contacts[1].public_key = carol.pub;
    if (memcmp(bob.pub.b, carol.pub.b, KEY_SIZE) > 0) {
        cli->contacts.contacts[0].public_key = carol.pub;
        cli->contacts.contacts[1].public_key = bob.pub;
    }
    for (size_t i = 0; i < cli->contacts.size; i++) {
        Contact* contact = &cli->contacts.contacts[i];
        const KeyPair* peer = memcmp(contact->public_key.b, bob.pub.b, KEY_SIZE) == 0 ? &bob : &carol;
        assert(create_contact_permission(&contact->received_permission, peer, &cli->keys.pub) == 0);
        Perm issued;
        assert(create_contact_permission(&issued, &cli->keys, &peer->pub) == 0);
        contact->issued_contact_permission_hash = hash_perm(&issued);
    }

    FeedDirectory directory = {.entries = calloc(1, sizeof(FeedDirectoryEntry)), .size = 1};
    assert(directory.entries);
    directory.entries[0].id = feed_id;
    assert(feed_collection_load(&cli->feeds, &directory) == 0);
    return cli;
}

static void destroy(struct Client* cli) {
    return_pending(cli);
    free(host.ciphertext.b);
    destroy_client(cli);
}

static FeedInvitation invitation_for(struct Client* cli, const KeyPair* peer) {
    Key rx, tx;
    assert(auth_session_keys(&rx, &tx, &cli->keys, &peer->pub, false) == 0);
    FeedInvitationBody body = {.source_feed_id = feed_id};
    body.contact_hash = contact_list_find_by_key(&cli->contacts, &peer->pub)->issued_contact_permission_hash;
    FeedInvitation invitation;
    assert(create_feed_invitation(&invitation, &cli->keys, &peer->pub,
        &body, 1000, &tx) == FEED_INVITATION_OK);
    sodium_memzero(&rx, sizeof(rx));
    sodium_memzero(&tx, sizeof(tx));
    return invitation;
}

static Perm validated_reply(
    struct Client* cli, const KeyPair* peer, const FeedInvitation* invitation, uint8_t destination
) {
    Key alice_rx, alice_tx, peer_rx, peer_tx;
    assert(auth_session_keys(&alice_rx, &alice_tx, &cli->keys, &peer->pub, false) == 0);
    assert(auth_session_keys(&peer_rx, &peer_tx, peer, &cli->keys.pub, true) == 0);
    HashT destination_feed = {{destination}}, decoded;
    Perm permission;
    const Contact* contact = contact_list_find_by_key(&cli->contacts, &peer->pub);
    HashT peer_contact_hash = hash_perm(&contact->received_permission);
    assert(create_feed_invitation_reply(
        &permission, invitation, peer, &cli->keys.pub, &contact->issued_contact_permission_hash,
        &peer_contact_hash, &destination_feed, 100, &peer_rx, &peer_tx
    ) == FEED_INVITATION_OK);
    FeedInvitationBody opened;
    assert(open_feed_invitation_reply(&decoded, &permission, invitation, &cli->keys.pub,
        &opened, 100, &alice_tx, &alice_rx) == FEED_INVITATION_OK);
    assert(hash_is_equal(&decoded, &destination_feed));
    assert(hash_is_equal(&opened.source_feed_id, &feed_id));
    assert(hash_is_equal(&opened.contact_hash, &contact->issued_contact_permission_hash));
    sodium_memzero(&alice_rx, sizeof(alice_rx));
    sodium_memzero(&alice_tx, sizeof(alice_tx));
    sodium_memzero(&peer_rx, sizeof(peer_rx));
    sodium_memzero(&peer_tx, sizeof(peer_tx));
    return permission;
}

static RecipientPage owned_page(struct Client* cli, uint64_t number, Perm* permissions, uint32_t count) {
    FeedRecipient recipient = {.public_key = permissions[0].giver,
        .permissions = permissions, .permission_count = count};
    RecipientPage source = {.feed_id = feed_id, .page_number = number, .recipients = &recipient, .size = 1};
    size_t size = recipient_page_size(&source), written;
    uint8_t* bytes = malloc(size);
    assert(bytes && marshal_recipient_page(bytes, size, &written, &source) == 0);
    RecipientPage result = {0};
    assert(parse_recipient_page(&result, bytes, written, &feed_id, &cli->keys.pub) == 0);
    free(bytes);
    return result;
}

static void drive_upload(struct Client* cli, ContextID id, bool cancel) {
    host.ended = false;
    for (size_t step = 0; step < 20 && !host.ended; step++) {
        client_poll(cli);
        if (cancel && host.pending) {
            assert(client_cancel_request(cli, id) == CLIENT_OK);
            return_pending(cli);
            return;
        }
        return_pending(cli);
        if (cli->net.states[id].state == CON_DEAD) {
            return;
        }
    }
    assert(host.ended);
}

static RecipientPage uploaded_page(struct Client* cli) {
    uint8_t* bytes = malloc(host.ciphertext.size);
    uint8_t scratch_bytes[CRYPT_RECORD_MAX + ENCRYPTED_CHUNK_OVERHEAD];
    Buffer scratch = {scratch_bytes, sizeof(scratch_bytes), 0};
    EncryptedBlobReader reader = {.remaining = host.ciphertext.size};
    size_t size = 0;
    assert(bytes);
    for (size_t offset = 0; offset < host.ciphertext.size;) {
        size_t consumed;
        int result = parse_encrypted_blob(&reader, &cli->account.data_key, &scratch,
            host.ciphertext.b + offset, host.ciphertext.size - offset, &consumed);
        assert(result == ENCRYPTED_BLOB_CHUNK || result == ENCRYPTED_BLOB_DONE);
        memcpy(bytes + size, scratch.b, scratch.size);
        size += scratch.size;
        offset += consumed;
    }
    assert(finish_encrypted_blob(&reader) == ENCRYPTED_BLOB_DONE);
    RecipientPage page = {0};
    assert(parse_recipient_page(&page, bytes, size, &feed_id, &cli->keys.pub) == 0);
    free(bytes);
    return page;
}

static void acknowledge(struct Client* cli, ContextID id, bool accepted) {
    uint8_t reply[BLOB_PUT_RESPONSE_SIZE];
    marshal_blob_put_response(reply, accepted ? BLOB_PUT_STORED : BLOB_PUT_REJECTED);
    assert(test_parse_response(cli, id, reply, sizeof(reply)) ==
           (accepted ? CLIENT_PARSE_DONE : CLIENT_ERR));
    assert(cli->net.states[id].state == CON_DEAD);
    for (size_t i = 0; i < BUFFER_BUCKETS; i++) {
        assert(cli->pool.buckets[i].available == cli->pool.buckets[i].capacity);
    }
}

static void saved_permissions(void) {
    struct Client* cli = setup();
    FeedInvitation invitation = invitation_for(cli, &bob);
    Perm first = validated_reply(cli, &bob, &invitation, 7), original = first;
    RecipientList* list = &cli->feeds.items[0].recipients;
    ContextID id;
    assert(recipient_permission_save(cli, &feed_id, &first, saved, &host, &id) == CLIENT_OK);
    assert(!list->size && !host.requests);
    first.data[0] ^= 1;
    drive_upload(cli, id, false);
    assert(!list->size && !host.callbacks);
    RecipientPage snapshot = uploaded_page(cli);
    assert(snapshot.size == 1 && snapshot.recipients[0].permission_count == 1);
    HashT stored_hash = hash_perm(snapshot.recipients[0].permissions), expected = hash_perm(&original);
    assert(hash_is_equal(&stored_hash, &expected));
    recipient_page_destroy(&snapshot);
    acknowledge(cli, id, true);
    assert(list->size == 1 && host.callbacks == 1 && host.result == CLIENT_PARSE_DONE);

    assert(recipient_permission_save(cli, &feed_id, &original, saved, &host, &id) == CLIENT_PARSE_DONE);
    assert(id == 0 && host.requests == 1 && host.callbacks == 1);
    Perm second = validated_reply(cli, &bob, &invitation, 8);
    assert(recipient_permission_save(cli, &feed_id, &second, saved, &host, &id) == CLIENT_OK);
    drive_upload(cli, id, false);
    assert(list->pages[0].recipients[0].permission_count == 1);
    acknowledge(cli, id, true);
    assert(list->pages[0].size == 1 && list->pages[0].recipients[0].permission_count == 2);

    FeedInvitation carol_invitation = invitation_for(cli, &carol);
    Perm third = validated_reply(cli, &carol, &carol_invitation, 9);
    assert(recipient_permission_save(cli, &feed_id, &third, saved, &host, &id) == CLIENT_OK);
    drive_upload(cli, id, false);
    snapshot = uploaded_page(cli);
    assert(snapshot.size == 2 && snapshot.recipients[0].permission_count == 2);
    assert(snapshot.recipients[1].permission_count == 1);
    recipient_page_destroy(&snapshot);
    acknowledge(cli, id, true);
    assert(list->pages[0].size == 2 && host.callbacks == 3);

    Perm fourth = validated_reply(cli, &bob, &invitation, 10);
    assert(recipient_permission_save(cli, &feed_id, &fourth, saved, &host, &id) == CLIENT_OK);
    drive_upload(cli, id, false);
    snapshot = uploaded_page(cli);
    assert(snapshot.recipients[0].permission_count == 3 && snapshot.recipients[1].permission_count == 1);
    HashT carol_hash = hash_perm(snapshot.recipients[1].permissions), original_carol = hash_perm(&third);
    assert(hash_is_equal(&carol_hash, &original_carol));
    recipient_page_destroy(&snapshot);
    acknowledge(cli, id, true);
    assert(list->pages[0].recipients[1].permissions == list->pages[0].permission_storage + 3);
    destroy(cli);
}

static void failed_saves(void) {
    for (int failure = 0; failure < 3; failure++) {
        struct Client* cli = setup();
        FeedInvitation invitation = invitation_for(cli, &bob);
        Perm first = validated_reply(cli, &bob, &invitation, 7);
        Perm second = validated_reply(cli, &bob, &invitation, 8);
        RecipientList* list = &cli->feeds.items[0].recipients;
        list->pages = malloc(sizeof(RecipientPage));
        assert(list->pages);
        list->size = 1;
        list->pages[0] = owned_page(cli, 0, &first, 1);
        Perm* original = list->pages[0].permission_storage;
        host.reject_begin = failure == 2;
        ContextID id;
        assert(recipient_permission_save(cli, &feed_id, &second, saved, &host, &id) == CLIENT_OK);
        drive_upload(cli, id, failure == 1);
        if (failure == 0) {
            acknowledge(cli, id, false);
        }
        assert(host.callbacks == 1 && host.result == CLIENT_ERR);
        assert(list->size == 1 && list->pages[0].permission_storage == original);
        assert(list->pages[0].recipients[0].permission_count == 1);

        host.reject_begin = false;
        assert(recipient_permission_save(cli, &feed_id, &second, saved, &host, &id) == CLIENT_OK);
        drive_upload(cli, id, false);
        acknowledge(cli, id, true);
        assert(host.callbacks == 2 && list->pages[0].recipients[0].permission_count == 2);
        destroy(cli);
    }
}

static void multiple_pages(void) {
    struct Client* cli = setup();
    FeedInvitation invitation = invitation_for(cli, &bob);
    Perm first = validated_reply(cli, &bob, &invitation, 7);
    Perm second = validated_reply(cli, &bob, &invitation, 8);
    FeedInvitation carol_invitation = invitation_for(cli, &carol);
    Perm third = validated_reply(cli, &carol, &carol_invitation, 9);
    RecipientList* list = &cli->feeds.items[0].recipients;
    list->pages = calloc(2, sizeof(RecipientPage));
    assert(list->pages);
    list->size = 2;
    list->pages[0] = owned_page(cli, 0, &first, 1);
    list->pages[1] = owned_page(cli, 1, &third, 1);
    cli->feeds.directory.entries[0].current_recipient_page = 1;
    Perm* previous = list->pages[0].permission_storage;
    ContextID id;
    assert(recipient_permission_save(cli, &feed_id, &first, saved, &host, &id) == CLIENT_PARSE_DONE);
    assert(!id && !host.requests && !host.callbacks);
    host.page_number = 1;
    assert(recipient_permission_save(cli, &feed_id, &second, saved, &host, &id) == CLIENT_OK);
    drive_upload(cli, id, false);
    RecipientPage snapshot = uploaded_page(cli);
    assert(snapshot.page_number == 1 && snapshot.size == 2);
    recipient_page_destroy(&snapshot);
    acknowledge(cli, id, true);
    assert(list->size == 2 && list->pages[0].permission_storage == previous);
    assert(list->pages[0].recipients[0].permission_count == 1 && list->pages[1].size == 2);
    assert(cli->feeds.directory.entries[0].current_recipient_page == 1);
    destroy(cli);
}

static void large_page(void) {
    struct Client* cli = setup();
    FeedInvitation invitation = invitation_for(cli, &bob);
    Perm* permissions = malloc(300 * sizeof(Perm));
    assert(permissions);
    for (size_t i = 0; i < 300; i++) {
        permissions[i] = validated_reply(cli, &bob, &invitation, (uint8_t)i);
    }
    RecipientList* list = &cli->feeds.items[0].recipients;
    list->pages = malloc(sizeof(RecipientPage));
    assert(list->pages);
    list->size = 1;
    list->pages[0] = owned_page(cli, 0, permissions, 300);
    free(permissions);
    Perm permission = validated_reply(cli, &bob, &invitation, 9);
    ContextID id;
    assert(recipient_permission_save(cli, &feed_id, &permission, saved, &host, &id) == CLIENT_OK);
    drive_upload(cli, id, false);
    assert(host.ciphertext.size > CRYPT_RECORD_MAX);
    RecipientPage snapshot = uploaded_page(cli);
    assert(snapshot.recipients[0].permission_count == 301);
    recipient_page_destroy(&snapshot);
    acknowledge(cli, id, true);
    assert(list->pages[0].recipients[0].permission_count == 301);
    destroy(cli);
}

static void unloaded_range(void) {
    struct Client* cli = setup();
    FeedInvitation invitation = invitation_for(cli, &bob);
    Perm permission = validated_reply(cli, &bob, &invitation, 7);
    cli->feeds.directory.entries[0].current_recipient_page = 1;
    ContextID id;
    assert(recipient_permission_save(cli, &feed_id, &permission, saved, &host, &id) == CLIENT_ERR);
    assert(!host.requests && !host.callbacks && !cli->feeds.items[0].recipients.size);
    destroy(cli);
}

static void accepted_replies(void) {
    struct Client* cli = setup();
    FeedInvitation invitation = invitation_for(cli, &bob);
    Perm permission = validated_reply(cli, &bob, &invitation, 7);
    ContextID id;
    assert(feed_invitation_accept(cli, &invitation, &permission, 999, saved, &host, &id) == CLIENT_OK);
    drive_upload(cli, id, false);
    acknowledge(cli, id, false);
    assert(!cli->feeds.items[0].recipients.size && host.result == CLIENT_ERR);

    // A failed PUT can retry while unexpired; live records still wait for acknowledgement.
    assert(feed_invitation_accept(cli, &invitation, &permission, 999, saved, &host, &id) == CLIENT_OK);
    drive_upload(cli, id, false);
    acknowledge(cli, id, true);
    assert(cli->feeds.items[0].recipients.size == 1 && host.callbacks == 2);
    assert(feed_invitation_accept(cli, &invitation, &permission, 999, saved, &host, &id) ==
           CLIENT_PARSE_DONE);
    assert(!id && host.requests == 2 && host.callbacks == 2);

    Perm another = validated_reply(cli, &bob, &invitation, 8);
    assert(feed_invitation_accept(cli, &invitation, &another, 999, saved, &host, &id) == CLIENT_OK);
    memset(&another, 0, sizeof(another)); // The uploader owns its snapshot, not this input.
    drive_upload(cli, id, false);
    acknowledge(cli, id, true);
    assert(cli->feeds.items[0].recipients.pages[0].recipients[0].permission_count == 2);
    destroy(cli);
}

static void denied_replies(void) {
    for (int reason = 0; reason < 8; reason++) {
        struct Client* cli = setup();
        FeedInvitation invitation = invitation_for(cli, &bob);
        Perm permission = validated_reply(cli, &bob, &invitation, 7);
        uint64_t now = 999;
        if (reason == 0) {
            now = 1000; // The exact deadline denies acceptance, including duplicate replies.
        } else if (reason == 1) {
            Contact* contact = contact_list_find_by_key(&cli->contacts, &bob.pub);
            contact->issued_contact_permission_hash.b[0] ^= 1;
        } else if (reason == 2) {
            feed_collection_destroy(&cli->feeds);
        } else if (reason == 3) {
            contact_list_destroy(&cli->contacts);
        } else if (reason == 4) {
            permission.signature.b[0] ^= 1;
        } else if (reason == 5) {
            invitation.signature.b[0] ^= 1;
        } else if (reason == 6) {
            cli->feeds.directory.entries[0].current_recipient_page = 1;
        } else {
            // Bob's old FEED reply stays signed, but its parent is no longer our current permission.
            Contact* contact = contact_list_find_by_key(&cli->contacts, &bob.pub);
            assert(create_contact_permission(&contact->received_permission, &bob, &cli->keys.pub) == 0);
        }
        ContextID id = 0;
        int expected = reason < 4 || reason == 7 ? CLIENT_DENIED : CLIENT_ERR;
        assert(feed_invitation_accept(cli, &invitation, &permission, now, saved, &host, &id) == expected);
        assert(!id && !host.requests && !host.callbacks);
        destroy(cli);
    }
}

typedef struct ReplyAfterLoad {
    FeedInvitation invitation;
    Perm permission;
    uint64_t now;
    ContextID upload;
    int result;
} ReplyAfterLoad;

static void accept_after_load(struct Client* cli, ContextID id, int result, void* context) {
    (void)id;
    ReplyAfterLoad* reply = context;
    assert(result == CLIENT_PARSE_DONE);
    reply->result = feed_invitation_accept(
        cli, &reply->invitation, &reply->permission, reply->now, saved, &host, &reply->upload
    );
}

static void load_then_accept(void) {
    for (int expired = 0; expired < 2; expired++) {
        struct Client* cli = setup();
        ReplyAfterLoad reply = {.invitation = invitation_for(cli, &bob), .now = 999};
        reply.permission = validated_reply(cli, &bob, &reply.invitation, 7);
        ContextID load;
        assert(recipient_list_get(cli, &cli->feeds.directory.entries[0],
            &cli->feeds.items[0].recipients, accept_after_load, &reply, &load) == CLIENT_OK);
        client_poll(cli);
        assert(host.ended && host.request.kind == REQUEST_BLOB_GET);

        // Simulate the deadline passing while the GET is pending; use fresh time in its callback.
        reply.now += expired;
        uint8_t missing[BLOB_GET_RESPONSE_SIZE];
        marshal_blob_get_response(missing, BLOB_GET_NOT_FOUND);
        assert(test_parse_response(cli, load, missing, sizeof(missing)) == CLIENT_PARSE_DONE);
        return_pending(cli);
        if (expired) {
            assert(reply.result == CLIENT_DENIED && !reply.upload && host.requests == 1);
        } else {
            assert(reply.result == CLIENT_OK && reply.upload && reply.upload != load);
            drive_upload(cli, reply.upload, false);
            acknowledge(cli, reply.upload, true);
            assert(cli->feeds.items[0].recipients.size == 1 && host.callbacks == 1);
        }
        destroy(cli);
    }
}

static uint64_t inbox_test_clock(void* context) {
    assert(context == &host);
    return host.now;
}

static void inbox_replies_ready(struct Client* cli, const InboxPage* page, int result, void* context) {
    assert(context == &host && !cli->inbox.reply_pass);
    assert(page && page->size == 3);
    host.callbacks++;
    host.result = result;
}

static ContextID next_request(struct Client* cli, RequestKind kind) {
    host.ended = false;
    for (int i = 0; i < 20 && !host.ended; ++i) {
        client_poll(cli);
        return_pending(cli);
    }
    assert(host.ended && host.request.kind == kind);
    return host.id;
}

static void fetched_replies(void) {
    for (int expired = 0; expired < 2; ++expired) {
        struct Client* cli = setup();
        uint8_t inbox[INBOX_GET_RESPONSE_SIZE + INBOX_BLOCK_HEADER_SIZE + 3 * INBOX_REPLY_SIZE];
        InboxResponse response = {.page_size = sizeof(inbox) - INBOX_GET_RESPONSE_SIZE};
        InboxBlockHeader block = {.id = 1, .expires_at = 2000, .payload_size = 3 * INBOX_REPLY_SIZE};
        size_t size = marshal_inbox_response(inbox, REQUEST_INBOX_GET, &response);
        size += marshal_inbox_block_header(inbox + size, &block);
        for (const KeyPair* peer = &bob; peer; peer = peer == &bob ? &carol : NULL) {
            InboxRecord record = {.kind = INBOX_FEED_REPLY};
            assert(create_contact_permission(&record.contact_permission, &cli->keys, &peer->pub) == 0);
            Contact* contact = contact_list_find_by_key(&cli->contacts, &peer->pub);
            contact->issued_contact_permission_hash = hash_perm(&record.contact_permission);
            record.invitation = invitation_for(cli, peer);
            record.feed_permission = validated_reply(cli, peer, &record.invitation, 7);
            if (peer == &bob) {
                // An invalid item at the front must not stop later replies.
                record.feed_permission.signature.b[0] ^= 1;
                size += marshal_inbox_record(inbox + size, &record);
                record.feed_permission.signature.b[0] ^= 1;
            }
            size += marshal_inbox_record(inbox + size, &record);
        }
        assert(size == sizeof(inbox));

        host.now = 999;
        assert(inbox_get_page_with_replies(cli, 0, 4096, inbox_test_clock, inbox_replies_ready, &host) == CLIENT_OK);
        ContextID id = next_request(cli, REQUEST_INBOX_GET);
        assert(test_parse_response(cli, id, inbox, sizeof(inbox)) == CLIENT_PARSE_DONE);
        assert(inbox_get_page_with_replies(cli, 0, 4096, inbox_test_clock, inbox_replies_ready, &host) == CLIENT_CONN_BUSY);
        id = next_request(cli, REQUEST_BLOB_GET);
        host.now += expired;
        uint8_t missing[BLOB_GET_RESPONSE_SIZE];
        marshal_blob_get_response(missing, BLOB_GET_NOT_FOUND);
        assert(test_parse_response(cli, id, missing, sizeof(missing)) == CLIENT_PARSE_DONE);
        RecipientList* list = &cli->feeds.items[0].recipients;
        if (expired) {
            assert(host.callbacks == 1 && host.result == CLIENT_PARSE_DONE && host.requests == 2 && !list->size);
            destroy(cli);
            continue;
        }

        id = next_request(cli, REQUEST_BLOB_PUT);
        assert(!list->size && !host.callbacks);
        uint8_t stored[BLOB_PUT_RESPONSE_SIZE];
        marshal_blob_put_response(stored, BLOB_PUT_STORED);
        assert(test_parse_response(cli, id, stored, sizeof(stored)) == CLIENT_PARSE_DONE);
        assert(list->pages[0].size == 1);
        id = next_request(cli, REQUEST_BLOB_PUT);
        assert(list->pages[0].size == 1);
        assert(test_parse_response(cli, id, stored, sizeof(stored)) == CLIENT_PARSE_DONE);
        assert(list->pages[0].size == 2 && host.callbacks == 1 && host.result == CLIENT_PARSE_DONE);

        size_t persisted_size = BLOB_GET_HEADER_SIZE + host.ciphertext.size;
        uint8_t* persisted = malloc(persisted_size);
        assert(persisted);
        marshal_blob_get_header(persisted, &host.request.data.blob.ciphertext_hash, host.ciphertext.size);
        memcpy(persisted + BLOB_GET_HEADER_SIZE, host.ciphertext.b, host.ciphertext.size);
        assert(inbox_get_page_with_replies(cli, 0, 4096, inbox_test_clock, inbox_replies_ready, &host) == CLIENT_OK);
        id = next_request(cli, REQUEST_INBOX_GET);
        assert(test_parse_response(cli, id, inbox, sizeof(inbox)) == CLIENT_PARSE_DONE);
        id = next_request(cli, REQUEST_BLOB_GET);
        assert(test_parse_response(cli, id, persisted, persisted_size) == CLIENT_PARSE_DONE);
        assert(host.callbacks == 2 && host.result == CLIENT_PARSE_DONE && host.requests == 6);
        assert(list->pages[0].size == 2 && !client_poll(cli));
        free(persisted);
        destroy(cli);
    }
}

int main(void) {
    assert(new_keypair(&bob) == 0 && new_keypair(&carol) == 0);
    saved_permissions();
    failed_saves();
    multiple_pages();
    large_page();
    unloaded_range();
    accepted_replies();
    denied_replies();
    load_then_accept();
    fetched_replies();
    sodium_memzero(&bob, sizeof(bob));
    sodium_memzero(&carol, sizeof(carol));
    return 0;
}
