/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "client.h"
#include "feed/feed_directory_requests.h"
#include "feed/feed_page_requests.h"
#include "feed/voucher.h"
#include "inbox/voucher_page_pass.h"
#include "inbox/voucher_page_requests.h"
#include "inbox/voucher_recovery.h"
#include "permissions/permission.h"
#include "permissions/permission_body.h"
#include "response_test.h"
#include "sz_common/crypto.h"
#include "sz_common/hash.h"
#include <stdlib.h>

static const HashT feed_id = {{12}};
static const HashT other_feed_id = {{13}};
static const uint64_t block_id = 20;

typedef struct StoredBlob {
    HashT label, hash;
    size_t size;
    uint8_t bytes[FEED_PAGE_MAX_SIZE + ENCRYPTED_BLOB_HEADER_SIZE + ENCRYPTED_CHUNK_OVERHEAD];
} StoredBlob;

static struct {
    VoucherSubmission packets[3];
    HashT acknowledged[3];
    bool consumed[3];
    StoredBlob blobs[5], upload;
    HashT get_label;
    size_t pulls, writes, checkpoints, directory_writes, acks, callbacks;
    uint32_t ack_count;
    size_t reject_write;
    bool lose_ack, empty, wait_for_put, checkpoint, reject_checkpoint;
    ContextID pending;
    RequestKind kind;
    uint64_t remaining;
    int result;
} host;

static StoredBlob* find_blob(const HashT* label) {
    for (size_t i = 0; i < sizeof(host.blobs) / sizeof(*host.blobs); i++) {
        if (!host.blobs[i].size || hash_is_equal(&host.blobs[i].label, label)) {
            return &host.blobs[i];
        }
    }
    assert(0 && "exhausted test storage");
    return NULL;
}

int request_begin(struct Client* cli, ContextID id) {
    (void)cli;
    (void)id;
    host.kind = 0;
    host.remaining = 0;
    return CLIENT_OK;
}

int request_write(struct Client* cli, ContextID id, Buffer* buffer) {
    (void)id;
    if (host.kind == REQUEST_BLOB_PUT) {
        assert(buffer->size <= host.remaining);
        memcpy(host.upload.bytes + host.upload.size - host.remaining, buffer->b, buffer->size);
        host.remaining -= buffer->size;
    } else {
        Request request = {.data.hash_batch = {.hashes = host.acknowledged, .capacity = 3}};
        assert(parse_request(&request, buffer->b, buffer->size) == 0);
        host.kind = request.kind;
        switch (request.kind) {
        case REQUEST_VOUCHER_INBOX_GET:
            assert(verify_inbox_request_signature(&request));
            assert(request.data.inbox.before_block_id == block_id + 1);
            host.pulls++;
            break;
        case REQUEST_BLOB_GET:
            host.get_label = request.data.blob.label;
            break;
        case REQUEST_BLOB_PUT: {
            assert(verify_blob_request_signature(&request));
            HashT directory_label, checkpoint_label;
            feed_directory_label(&directory_label);
            voucher_recovery_label(&checkpoint_label);
            if (hash_is_equal(&request.data.blob.label, &directory_label)) {
                host.directory_writes++;
            }
            host.checkpoint = hash_is_equal(&request.data.blob.label, &checkpoint_label);
            host.checkpoints += host.checkpoint;
            host.writes += !host.checkpoint;

            host.remaining = request.data.blob.ciphertext_size;
            assert(host.remaining <= sizeof(host.upload.bytes));
            host.upload.label = request.data.blob.label;
            host.upload.hash = request.data.blob.ciphertext_hash;
            host.upload.size = (size_t)host.remaining;
            break;
        }
        case REQUEST_VOUCHER_INBOX_ACK:
            assert(valid_hash_batch_request(&request));
            host.ack_count = request.data.hash_batch.count;
            host.acks++;
            break;
        default:
            assert(0 && "unexpected request");
        }
    }
    client_return_buffer(cli, buffer);
    return CLIENT_OK;
}

int request_end(struct Client* cli, ContextID id) {
    if (host.kind == REQUEST_BLOB_GET) {
        StoredBlob* blob = find_blob(&host.get_label);
        uint8_t reply[BLOB_GET_HEADER_SIZE + sizeof(blob->bytes)];
        if (!blob->size) {
            marshal_blob_get_response(reply, BLOB_GET_NOT_FOUND);
            assert(test_parse_response(cli, id, reply, BLOB_GET_RESPONSE_SIZE) == CLIENT_NOT_FOUND);
        } else {
            marshal_blob_get_header(reply, &blob->hash, blob->size);
            memcpy(reply + BLOB_GET_HEADER_SIZE, blob->bytes, blob->size);
            assert(test_parse_response(cli, id, reply, BLOB_GET_HEADER_SIZE + blob->size)
                   == CLIENT_PARSE_DONE);
        }
    } else if (host.kind == REQUEST_VOUCHER_INBOX_GET) {
        uint8_t reply[INBOX_GET_RESPONSE_SIZE + INBOX_BLOCK_HEADER_SIZE + 3 * VOUCHER_SUBMISSION_SIZE];
        uint32_t payload = 0;
        for (size_t i = 0; !host.empty && i < 3; i++) {
            if (!host.consumed[i]) {
                payload += VOUCHER_SUBMISSION_SIZE;
            }
        }
        InboxResponse response = {.status = INBOX_RESPONSE_OK};
        if (payload) {
            response.page_size = INBOX_BLOCK_HEADER_SIZE + payload;
            response.has_older = true;
        }
        size_t size = marshal_inbox_response(reply, host.kind, &response);
        if (payload) {
            InboxBlockHeader block = {.id = block_id, .expires_at = 3000, .payload_size = payload};
            size += marshal_inbox_block_header(reply + size, &block);
            for (size_t i = 0; i < 3; i++) {
                if (!host.consumed[i]) {
                    size += marshal_voucher_submission(reply + size, &host.packets[i]);
                }
            }
        }
        assert(test_parse_response(cli, id, reply, size) ==
               (payload ? CLIENT_PARSE_DONE : CLIENT_NOT_FOUND));
    } else if (host.kind == REQUEST_BLOB_PUT) {
        assert(!host.remaining);
        if (host.wait_for_put && !host.checkpoint) {
            host.pending = id;
            return CLIENT_OK;
        }
        bool accepted = host.checkpoint ? !host.reject_checkpoint : host.writes != host.reject_write;
        if (accepted) {
            *find_blob(&host.upload.label) = host.upload;
        }
        uint8_t reply[BLOB_PUT_RESPONSE_SIZE];
        marshal_blob_put_response(reply, accepted ? BLOB_PUT_STORED : BLOB_PUT_REJECTED);
        assert(test_parse_response(cli, id, reply, sizeof(reply)) ==
               (accepted ? CLIENT_PARSE_DONE : CLIENT_ERR));
    } else {
        assert(host.kind == REQUEST_VOUCHER_INBOX_ACK);
        if (host.lose_ack) {
            host.lose_ack = false;
            assert(client_request_failed(cli, id) == CLIENT_ERR);
        } else {
            for (size_t i = 0; i < 3; i++) {
                HashT hash = hash_voucher(&host.packets[i].voucher);
                for (size_t j = 0; j < host.ack_count; j++) {
                    host.consumed[i] |= hash_is_equal(&hash, &host.acknowledged[j]);
                }
            }
            uint8_t reply[HASH_BATCH_RESPONSE_SIZE];
            marshal_hash_batch_response(reply, host.kind, HASH_BATCH_APPLIED);
            assert(test_parse_response(cli, id, reply, sizeof(reply)) == CLIENT_PARSE_DONE);
        }
    }
    return CLIENT_OK;
}

void request_abort(struct Client* cli, ContextID id) {
    (void)cli;
    assert(host.pending == id);
    host.pending = 0;
}

static struct Client* setup(size_t initial_posts, bool interleaved) {
    memset(&host, 0, sizeof(host));
    struct Client* cli = init_client(0);
    KeyPair sender;
    assert(cli && new_keypair(&cli->keys) == 0 && new_keypair(&sender) == 0);
    cli->logged_in = true;
    cli->account.data_key = (Key){{19}};
    size_t feed_count = interleaved ? 2 : 1;
    FeedDirectory directory = {
        .entries = calloc(feed_count, sizeof(FeedDirectoryEntry)), .size = feed_count
    };
    assert(directory.entries);
    directory.entries[0] = (FeedDirectoryEntry){.id = feed_id, .current_page_number = 1};
    if (interleaved) {
        directory.entries[1] = (FeedDirectoryEntry){.id = other_feed_id, .current_page_number = 1};
    }
    assert(feed_collection_load(&cli->feeds, &directory) == FEED_DIRECTORY_OK);
    FeedPage page = {0};
    assert(feed_page_init(&page, 1) == FEED_PAGE_OK);
    uint8_t old_post[POST_SIZE] = {0};
    for (size_t i = 0; i < initial_posts; i++) {
        assert(feed_page_append_new_post(&page, old_post) == FEED_PAGE_OK);
    }
    assert(feed_store_page(&cli->feeds.items[0], &page) == FEED_PAGE_OK);
    if (interleaved) {
        assert(feed_page_init(&page, 1) == FEED_PAGE_OK);
        assert(feed_store_page(&cli->feeds.items[1], &page) == FEED_PAGE_OK);
    }

    cli->contacts = (ContactList){.contacts = calloc(1, sizeof(Contact)), .size = 1};
    assert(cli->contacts.contacts);
    Contact* contact = cli->contacts.contacts;
    contact->public_key = sender.pub;
    contact->issued_feed_permission_hashes = malloc(feed_count * sizeof(HashT));
    assert(contact->issued_feed_permission_hashes);
    contact->issued_feed_permission_count = feed_count;

    VoucherSubmission packet = {0};
    assert(create_contact_permission(&packet.contact, &cli->keys, &sender.pub) == 0);
    contact->issued_contact_permission_hash = hash_perm(&packet.contact);
    Key rx, tx, sender_rx, sender_tx, package_key = {{30}};
    assert(auth_session_keys(&rx, &tx, &cli->keys, &sender.pub, true) == 0);
    assert(auth_session_keys(&sender_rx, &sender_tx, &sender, &cli->keys.pub, false) == 0);
    Perm permissions[2];
    for (size_t i = 0; i < feed_count; i++) {
        Perm* perm = &permissions[i];
        *perm = (Perm){.kind = PERMISSION_FEED, .giver = cli->keys.pub,
            .recipient = sender.pub, .contact_hash = contact->issued_contact_permission_hash};
        PermissionBody routing = {.destination_feed_id = cli->feeds.items[i].id};
        assert(encrypt_permission_body(perm, &routing, &tx) == 0);
        HashT hash = hash_perm(perm);
        assert(sign_hash(&cli->keys.priv, &perm->signature, &hash) == 0);
        contact->issued_feed_permission_hashes[i] = hash;
    }

    for (uint8_t i = 0; i < 3; i++) {
        size_t destination = interleaved && i == 1 ? 1 : 0;
        packet.feed = permissions[destination];
        uint8_t package = interleaved && i == 2 ? 1 : i + 1;
        packet.voucher = (Voucher){.recipient = cli->keys.pub, .package_hash = {{package}},
            .package_size = 4096, .expires_at = 1,
            .permission_hash = contact->issued_feed_permission_hashes[destination]};
        assert(seal_voucher(&packet.voucher, &sender, &package_key, &sender_tx) == VOUCHER_OK);
        host.packets[i] = packet;
    }
    return cli;
}

static void completed(struct Client* cli, VoucherPagePass* pass, int result, void* context) {
    assert(context == &host && !cli->voucher_pass && !pass->request && !pass->save.request);
    host.callbacks++;
    host.result = result;
}

static void drive(struct Client* cli) {
    for (int i = 0; i < 120 && cli->voucher_pass && !host.pending; i++) {
        client_poll(cli);
    }
    assert(!cli->voucher_pass || host.pending);
}

static void expect_ack(uint32_t index, size_t packet) {
    assert(index < host.ack_count);
    HashT hash = hash_voucher(&host.packets[packet].voucher);
    assert(hash_is_equal(&hash, &host.acknowledged[index]));
}

static void mixed_page_and_lost_ack(void) {
    struct Client* cli = setup(0, false);
    host.packets[1].voucher.signature.b[0] ^= 1;
    host.lose_ack = true;
    VoucherPagePass pass = {0};
    assert(voucher_page_pass_start(cli, &pass, block_id + 1, 4096, completed, &host) == CLIENT_OK);
    drive(cli);
    assert(host.callbacks == 1 && host.result == CLIENT_ERR);
    assert(pass.block_id == block_id && pass.has_older);
    assert(host.pulls == 1 && host.writes == 1 && host.acks == 1 && host.ack_count == 2);
    expect_ack(0, 0);
    expect_ack(1, 2);
    assert(voucher_inbox_find_page(&cli->voucher_inbox, block_id)->size == 3);
    assert(feed_find_page(&cli->feeds.items[0], 1)->size == 2);

    assert(voucher_page_pass_retry(cli, &pass) == CLIENT_OK);
    drive(cli);
    assert(host.callbacks == 2 && host.result == CLIENT_ERR); // Invalid signature still reported.
    assert(host.pulls == 1 && host.writes == 1 && host.acks == 2 && host.ack_count == 2);
    expect_ack(0, 0);
    expect_ack(1, 2);
    const VoucherPage* page = voucher_inbox_find_page(&cli->voucher_inbox, block_id);
    assert(page->size == 1 && page->vouchers[0].voucher.package_hash.b[0] == 2);
    voucher_page_pass_destroy(cli, &pass);
    destroy_client(cli);
}

static void interrupted_rollover(void) {
    struct Client* cli = setup(FEED_PAGE_MAX_POSTS - 1, false);
    host.reject_write = 3; // The first post and the rollover directory are already stored.
    VoucherPagePass pass = {0};
    assert(voucher_page_pass_start(cli, &pass, block_id + 1, 4096, completed, &host) == CLIENT_OK);
    drive(cli);
    assert(host.callbacks == 1 && host.result == CLIENT_ERR && host.writes == 3);
    assert(host.acks == 1 && host.ack_count == 1 && host.directory_writes == 1);
    expect_ack(0, 0);
    assert(voucher_inbox_find_page(&cli->voucher_inbox, block_id)->size == 2);
    assert(cli->feeds.items[0].current_page_number == 1);

    assert(voucher_page_pass_retry(cli, &pass) == CLIENT_OK);
    drive(cli);
    assert(host.callbacks == 2 && host.result == CLIENT_PARSE_DONE);
    assert(host.pulls == 1 && host.writes == 4 && host.directory_writes == 1);
    assert(host.acks == 2 && host.ack_count == 2);
    expect_ack(0, 1);
    expect_ack(1, 2);
    assert(cli->feeds.items[0].current_page_number == 2);
    const FeedPage* next = feed_find_page(&cli->feeds.items[0], 2);
    assert(next->size == 2 && next->next_post_number == FEED_PAGE_MAX_POSTS + 2);
    assert(post_get_number(next->posts) == FEED_PAGE_MAX_POSTS);
    assert(post_get_number(next->posts + POST_SIZE) == FEED_PAGE_MAX_POSTS + 1);
    const VoucherPage* page = voucher_inbox_find_page(&cli->voucher_inbox, block_id);
    assert(page->size == 0);
    voucher_page_pass_destroy(cli, &pass);
    destroy_client(cli);
}

static void failed_checkpoint(void) {
    struct Client* cli = setup(0, false);
    host.reject_checkpoint = true;
    VoucherPagePass pass = {0};
    assert(voucher_page_pass_start(cli, &pass, block_id + 1, 4096, completed, &host) == CLIENT_OK);
    drive(cli);
    assert(host.result == CLIENT_ERR && host.checkpoints == 1 && !host.writes && !host.acks);

    host.reject_checkpoint = false;
    assert(voucher_page_pass_retry(cli, &pass) == CLIENT_OK);
    drive(cli);
    assert(host.result == CLIENT_PARSE_DONE && host.checkpoints == 3 && host.writes == 1 && host.acks == 1);
    assert(feed_find_page(&cli->feeds.items[0], 1)->size == 3);
    voucher_page_pass_destroy(cli, &pass);
    destroy_client(cli);
}

static void restart_after_rollover(bool missing_page) {
    struct Client* cli = setup(FEED_PAGE_MAX_POSTS - 1, false);
    host.lose_ack = true;
    host.reject_write = missing_page ? 3 : 0;
    VoucherPagePass pass = {0};
    assert(voucher_page_pass_start(cli, &pass, block_id + 1, 4096, completed, &host) == CLIENT_OK);
    drive(cli);
    assert(host.result == CLIENT_ERR && host.writes == 3 && host.acks == 1 && host.checkpoints == 2);
    assert(!host.consumed[0] && !host.consumed[1] && !host.consumed[2]);

    // Keep only the login inputs and the blobs the node accepted. The pass and feed cache are lost.
    KeyPair keys = cli->keys;
    Key data_key = cli->account.data_key;
    ContactList contacts = cli->contacts;
    cli->contacts = (ContactList){0};
    voucher_page_pass_destroy(cli, &pass);
    destroy_client(cli);

    HashT label;
    feed_directory_label(&label);
    StoredBlob stored = *find_blob(&label);
    BlobCrypt crypt = {0};
    assert(stored.size > ENCRYPTED_BLOB_HEADER_SIZE);
    assert(decrypt_blob_header(&crypt, stored.bytes, ENCRYPTED_BLOB_HEADER_SIZE, &data_key) == 0);
    Buffer plaintext = {
        .b = stored.bytes + ENCRYPTED_BLOB_HEADER_SIZE,
        .size = (uint32_t)(stored.size - ENCRYPTED_BLOB_HEADER_SIZE),
        .cap = (uint32_t)(stored.size - ENCRYPTED_BLOB_HEADER_SIZE),
    };
    assert(decrypt_blob_chunk(&crypt, &plaintext, true) == 0);
    FeedDirectory directory = {0};
    assert(parse_feed_directory(&directory, plaintext.b, plaintext.size) == FEED_DIRECTORY_OK);
    assert(directory.size == 1 && directory.entries[0].current_page_number == 2);

    cli = init_client(0);
    assert(cli);
    cli->keys = keys;
    cli->account.data_key = data_key;
    cli->contacts = contacts;
    cli->logged_in = true;
    assert(feed_collection_load(&cli->feeds, &directory) == FEED_DIRECTORY_OK);
    assert(!cli->feeds.items[0].size);

    assert(voucher_page_pass_start(cli, &pass, block_id + 1, 4096, completed, &host) == CLIENT_OK);
    drive(cli);
    assert(host.pulls == 2 && host.directory_writes == 1);
    if (missing_page) {
        assert(host.result == CLIENT_PARSE_DONE && host.acks == 3 && host.writes == 5);
        expect_ack(0, 1);
        expect_ack(1, 2);
    } else {
        assert(host.result == CLIENT_NOT_FOUND && host.acks == 2 && host.writes == 3);
        expect_ack(0, 0);
        expect_ack(1, 1);
        expect_ack(2, 2);
    }
    assert(host.consumed[0] && host.consumed[1] && host.consumed[2]);
    const FeedPage* current = feed_find_page(&cli->feeds.items[0], 2);
    assert(current && current->size == 2 && current->next_post_number == FEED_PAGE_MAX_POSTS + 2);
    assert(post_get_number(current->posts) == FEED_PAGE_MAX_POSTS);
    assert(post_get_number(current->posts + POST_SIZE) == FEED_PAGE_MAX_POSTS + 1);
    voucher_page_pass_destroy(cli, &pass);
    destroy_client(cli);
}

static void empty_and_shutdown(void) {
    struct Client* cli = setup(0, false);
    host.empty = true;
    VoucherPagePass pass = {0}, other = {0};
    assert(voucher_page_pass_start(cli, &pass, block_id + 1, 4096, completed, &host) == CLIENT_OK);
    assert(voucher_page_pass_start(cli, &other, block_id + 1, 4096, completed, &host)
           == CLIENT_CONN_BUSY);
    drive(cli);
    assert(host.callbacks == 1 && host.result == CLIENT_NOT_FOUND && !pass.block_id);
    assert(!host.writes && !host.acks);
    voucher_page_pass_destroy(cli, &pass);

    host.empty = false;
    host.wait_for_put = true;
    assert(voucher_page_pass_start(cli, &pass, block_id + 1, 4096, completed, &host) == CLIENT_OK);
    drive(cli);
    assert(host.pending && host.callbacks == 1 && !host.acks);
    destroy_client(cli);
    assert(!host.pending && host.callbacks == 2 && host.result == CLIENT_ERR && !host.acks);
    assert(!pass.ready && !pass.saved_hashes);
}

static void interleaved_feeds(bool duplicate) {
    struct Client* cli = setup(0, true);
    if (duplicate) {
        host.packets[2] = host.packets[0];
    }
    VoucherPagePass pass = {0};
    assert(voucher_page_pass_start(cli, &pass, block_id + 1, 4096, completed, &host) == CLIENT_OK);
    drive(cli);
    assert(host.callbacks == 1 && host.result == CLIENT_PARSE_DONE);
    assert(host.writes == 2 && !host.directory_writes && host.acks == 1 && host.ack_count == 3);
    expect_ack(0, 0);
    expect_ack(1, 2);
    expect_ack(2, 1);
    const FeedPage* first = feed_find_page(&cli->feeds.items[0], 1);
    const FeedPage* second = feed_find_page(&cli->feeds.items[1], 1);
    assert(first->size == (duplicate ? 1 : 2) && second->size == 1);
    assert(first->posts[POST_PACKAGE_HASH_OFFSET] == 1);
    if (!duplicate) {
        assert(first->posts[POST_SIZE + POST_PACKAGE_HASH_OFFSET] == 1);
        HashT first_label, second_label;
        post_get_package_label(first->posts, &first_label);
        post_get_package_label(first->posts + POST_SIZE, &second_label);
        assert(!hash_is_equal(&first_label, &second_label));
    }
    assert(second->posts[POST_PACKAGE_HASH_OFFSET] == 2);
    voucher_page_pass_destroy(cli, &pass);
    destroy_client(cli);
}

int main(void) {
    mixed_page_and_lost_ack();
    failed_checkpoint();
    interrupted_rollover();
    restart_after_rollover(false);
    restart_after_rollover(true);
    empty_and_shutdown();
    interleaved_feeds(false);
    interleaved_feeds(true);
    return 0;
}
