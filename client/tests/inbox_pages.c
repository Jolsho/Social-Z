/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "response_test.h"
#include "client.h"
#include "inbox/inbox_requests.h"
#include "networking/context.h"
#include "sz_common/crypto.h"
#include "sz_common/hash.h"
#include <stdlib.h>

#undef realloc
void* realloc(void* memory, size_t size);
static int allocations_before_failure = -1;
void* inbox_test_realloc(void* memory, size_t size) {
    if (allocations_before_failure == 0) {
        return NULL;
    }
    if (allocations_before_failure > 0) {
        allocations_before_failure--;
    }
    return realloc(memory, size);
}

static struct {
    Buffer* pending[MAX_CONNS];
    uint8_t response[16 * 1024];
    uint8_t submission[INBOX_RECORD_MAX_SIZE];
    size_t size, begins, writes, callbacks;
    size_t submission_size;
    uint64_t before, installed;
    int result, reject_stage;
    bool synchronous, return_in_write, return_on_abort;
} host;

static void deliver(struct Client* cli, ContextID id, size_t chunk_size);

static void return_pending(struct Client* cli, ContextID id) {
    if (host.pending[id]) {
        Buffer* buffer = host.pending[id];
        host.pending[id] = NULL;
        client_return_buffer(cli, buffer);
    }
}

int request_begin(struct Client* cli, ContextID id) {
    (void)cli;
    assert(!host.pending[id]);
    host.begins++;
    return host.reject_stage == 1 ? CLIENT_ERR : CLIENT_OK;
}

int request_write(struct Client* cli, ContextID id, Buffer* buffer) {
    assert(buffer == &cli->net.send_buffers[id] && !host.pending[id]);
    host.writes++;
    if (host.reject_stage == 2) {
        return CLIENT_ERR;
    }
    if (host.submission_size) {
        assert(buffer->size == INBOX_SUBMISSION_HEADER_SIZE + host.submission_size + SIGNATURE_SIZE);
        assert(verify_inbox_submission_signature(&cli->keys.pub, buffer->b, buffer->size));
        assert(memcmp(buffer->b + INBOX_SUBMISSION_HEADER_SIZE, host.submission, host.submission_size) == 0);
    } else {
        Request request = {0};
        assert(parse_request(&request, buffer->b, buffer->size) == 0);
        assert(request.kind == REQUEST_INBOX_GET && verify_inbox_request_signature(&request));
        assert(request.data.inbox.before_block_id == host.before);
        assert(memcmp(request.data.inbox.owner.b, cli->keys.pub.b, KEY_SIZE) == 0);
    }
    host.pending[id] = buffer;
    if (host.return_in_write) {
        return_pending(cli, id);
    }
    return CLIENT_OK;
}

int request_end(struct Client* cli, ContextID id) {
    if (host.reject_stage == 3) {
        return CLIENT_ERR;
    }
    if (host.synchronous) {
        deliver(cli, id, 5);
    }
    return CLIENT_OK;
}

void request_abort(struct Client* cli, ContextID id) {
    if (host.return_on_abort) {
        return_pending(cli, id);
    }
}

static void completed(
    struct Client* cli, ContextID id, const InboxPage* page, int result, void* context
) {
    assert(context == &host && !cli->inbox.request);
    assert(cli->net.states[id].state == CON_CLOSING);
    host.callbacks++;
    host.result = result;
    host.installed = page ? page->block.id : 0;
    assert((page != NULL) == (result == CLIENT_PARSE_DONE));
    if (page) {
        assert(inbox_find_page(&cli->inbox, page->block.id) == page);
    }
}

static InboxRecord make_message(struct Client* cli, size_t index, size_t count) {
    InboxRecord record = {
        .kind = (InboxKind)(index % 2 + 1),
        .contact_permission = {.giver = cli->keys.pub, .recipient = {{11}},
            .kind = PERMISSION_CONTACT, .nonce = {{33}}, .signature = {{44}}},
        .invitation = {.sender = {{11}}, .recipient = cli->keys.pub,
            .nonce = {{(uint8_t)(count - index)}}, .expires_at = 2000, .data = {44}, .signature = {{55}}},
    };
    if (record.kind == INBOX_FEED_REPLY) {
        record.invitation.sender = cli->keys.pub;
        record.invitation.recipient = (Key){{11}};
        record.feed_permission = (Perm){.giver = {{11}}, .recipient = cli->keys.pub,
            .kind = PERMISSION_FEED, .contact_hash = {{99}}, .data = {66}, .signature = {{77}}};
    }
    return record;
}

static void build_reply(struct Client* cli, uint64_t block_id, bool has_older, size_t count) {
    InboxBlockHeader block = {.id = block_id, .expires_at = 3000};
    size_t cursor = INBOX_GET_RESPONSE_SIZE + INBOX_BLOCK_HEADER_SIZE;
    for (size_t i = 0; i < count; i++) {
        InboxRecord record = make_message(cli, i, count);
        assert(cursor + INBOX_RECORD_MAX_SIZE <= sizeof(host.response));
        cursor += marshal_inbox_record(host.response + cursor, &record);
    }
    block.payload_size = (uint32_t)(cursor - INBOX_GET_RESPONSE_SIZE - INBOX_BLOCK_HEADER_SIZE);
    marshal_inbox_block_header(host.response + INBOX_GET_RESPONSE_SIZE, &block);
    InboxResponse response = {.status = INBOX_RESPONSE_OK,
        .page_size = cursor - INBOX_GET_RESPONSE_SIZE, .has_older = has_older};
    assert(marshal_inbox_response(host.response, REQUEST_INBOX_GET, &response) == INBOX_GET_RESPONSE_SIZE);
    host.size = cursor;
}

static struct Client* setup(void) {
    memset(&host, 0, sizeof(host));
    allocations_before_failure = -1;
    struct Client* cli = init_client(0);
    assert(cli && new_keypair(&cli->keys) == 0);
    cli->logged_in = true;
    build_reply(cli, 30, true, 3);
    return cli;
}

static ContextID start(struct Client* cli, uint64_t before, uint32_t limit) {
    ContextID id;
    host.before = before;
    assert(inbox_get_page(cli, before, limit, completed, &host, &id) == CLIENT_OK);
    assert(cli->inbox.request == id);
    return id;
}

static void deliver(struct Client* cli, ContextID id, size_t chunk_size) {
    size_t cursor = 0;
    while (cursor < host.size) {
        uint8_t chunk[1024];
        size_t size = host.size - cursor;
        if (size > chunk_size) {
            size = chunk_size;
        }
        assert(size <= sizeof(chunk));
        memcpy(chunk, host.response + cursor, size);
        int result = test_parse_response(cli, id, chunk, size);
        memset(chunk, 0xdd, sizeof(chunk)); // Incoming host slices never remain valid after return.
        cursor += size;
        if (result != CLIENT_OK) {
            assert(cursor == host.size);
            return;
        }
    }
    assert(0 && "complete response was not recognized");
}

static void teardown(struct Client* cli) {
    allocations_before_failure = -1;
    assert(!cli->inbox.request);
    for (ContextID id = 1; id < MAX_CONNS; id++) {
        return_pending(cli, id);
        assert(cli->net.states[id].state == CON_DEAD);
    }
    for (size_t i = 0; i < BUFFER_BUCKETS; i++) {
        assert(cli->pool.buckets[i].available == cli->pool.buckets[i].capacity);
    }
    destroy_client(cli);
}

static void newest_first_pages_and_refresh(void) {
    for (size_t chunk_size = 1; chunk_size <= 1024; chunk_size *= 32) {
        struct Client* cli = setup();
        ContextID id = start(cli, 0, 64 * 1024);
        ContextID ignored;
        assert(inbox_get_page(cli, 0, 64 * 1024, completed, &host, &ignored) == CLIENT_CONN_BUSY);
        assert(!host.begins && !host.callbacks);
        client_poll(cli);
        deliver(cli, id, chunk_size);
        assert(host.result == CLIENT_PARSE_DONE && host.installed == 30);
        assert(host.callbacks == 1 && cli->inbox.size == 1);
        InboxPage* page = inbox_find_page(&cli->inbox, 30);
        assert(page && page->size == 3 && page->has_older);
        assert(page->messages[0].invitation.nonce.b[0] == 3);
        assert(page->messages[1].invitation.nonce.b[0] == 2);
        assert(page->messages[2].invitation.nonce.b[0] == 1);
        return_pending(cli, id);

        // Block 20 expired; the signed older-than cursor still permits the next retained block 10.
        build_reply(cli, 10, false, 1);
        id = start(cli, 30, 64 * 1024);
        client_poll(cli);
        deliver(cli, id, chunk_size);
        return_pending(cli, id);
        assert(cli->inbox.size == 2 && cli->inbox.pages[0].block.id == 30);
        assert(cli->inbox.pages[1].block.id == 10 && !cli->inbox.pages[1].has_older);

        // New arrivals are picked up by refreshing newest, without disturbing older navigation.
        build_reply(cli, 40, true, 2);
        id = start(cli, 0, 64 * 1024);
        client_poll(cli);
        deliver(cli, id, chunk_size);
        return_pending(cli, id);
        assert(cli->inbox.pages[0].block.id == 40 && cli->inbox.size == 3);

        build_reply(cli, 40, true, 9);
        id = start(cli, 0, 64 * 1024);
        client_poll(cli);
        size_t prefix = host.size - 1;
        assert(test_parse_response(cli, id, host.response, prefix) == CLIENT_OK);
        assert(inbox_find_page(&cli->inbox, 40)->size == 2); // Partial refresh remains staged.
        assert(test_parse_response(cli, id, host.response + prefix, 1) == CLIENT_PARSE_DONE);
        return_pending(cli, id);
        assert(inbox_find_page(&cli->inbox, 40)->size == 9 && cli->inbox.size == 3);
        inbox_remove_page(&cli->inbox, 30);
        inbox_remove_page(&cli->inbox, 999);
        assert(cli->inbox.size == 2 && cli->inbox.pages[1].block.id == 10);
        teardown(cli);
    }

    for (int scenario = 0; scenario < 2; scenario++) {
        struct Client* cli = setup();
        host.synchronous = true;
        host.return_in_write = scenario == 1;
        ContextID id = start(cli, 0, 64 * 1024);
        client_poll(cli);
        assert(host.callbacks == 1 && host.result == CLIENT_PARSE_DONE);
        return_pending(cli, id);
        teardown(cli);
    }
}

static void missing_denied_and_empty_blocks(void) {
    for (int scenario = 0; scenario < 3; scenario++) {
        struct Client* cli = setup();
        if (scenario < 2) {
            InboxResponse response = {.status = scenario ? INBOX_RESPONSE_DENIED : INBOX_RESPONSE_OK};
            host.size = marshal_inbox_response(host.response, REQUEST_INBOX_GET, &response);
        } else {
            build_reply(cli, 30, false, 0);
        }
        ContextID id = start(cli, 0, 64 * 1024);
        client_poll(cli);
        deliver(cli, id, 1);
        int expected = scenario == 0 ? CLIENT_NOT_FOUND : scenario == 1 ? CLIENT_DENIED : CLIENT_PARSE_DONE;
        assert(host.result == expected && host.callbacks == 1);
        assert(cli->inbox.size == (scenario == 2 ? 1 : 0));
        return_pending(cli, id);
        teardown(cli);
    }
}

static void malformed_and_interrupted_responses(void) {
    for (int scenario = 0; scenario < 13; scenario++) {
        struct Client* cli = setup();
        ContextID id = start(cli, 0, 64 * 1024);
        client_poll(cli);
        deliver(cli, id, 1024);
        return_pending(cli, id);
        InboxRecord* original = inbox_find_page(&cli->inbox, 30)->messages;
        build_reply(cli, 30, true, 9);
        uint32_t limit = scenario == 0 ? INBOX_BLOCK_HEADER_SIZE : 64 * 1024;
        uint64_t before = scenario == 1 ? 30 : 0;
        id = start(cli, before, limit);
        client_poll(cli);

        if (scenario == 2) {
            host.response[INBOX_GET_RESPONSE_SIZE + 9] = 0; // Reserved block ID zero.
        } else if (scenario == 3) {
            host.response[14] = 2;
        } else if (scenario == 4) {
            host.response[INBOX_GET_RESPONSE_SIZE + 21] ^= 1; // Block/reply length disagreement.
        } else if (scenario == 5) {
            host.response[INBOX_GET_RESPONSE_SIZE] = 1; // Block version.
        } else if (scenario == 6) {
            host.response[INBOX_GET_RESPONSE_SIZE + INBOX_BLOCK_HEADER_SIZE + 1] = 99; // Message kind.
        } else if (scenario == 7) {
            size_t contact = INBOX_GET_RESPONSE_SIZE + INBOX_BLOCK_HEADER_SIZE + INBOX_RECORD_HEADER_SIZE;
            host.response[contact + 2 * KEY_SIZE + 1] = PERMISSION_FEED;
        } else if (scenario == 8) {
            host.response[host.size++] = 0; // Reject a trailing byte before installing anything.
        } else if (scenario == 9) {
            host.response[1] = 2;
        } else if (scenario == 10) {
            host.response[3] = REQUEST_BLOB_GET;
        }
        if (scenario >= 11) {
            assert(test_parse_response(cli, id, host.response, host.size - 1) == CLIENT_OK);
            if (scenario == 11) {
                assert(client_request_failed(cli, id) == CLIENT_ERR);
            } else {
                host.return_on_abort = true;
                assert(client_cancel_request(cli, id) == CLIENT_OK);
            }
        } else {
            assert(test_parse_response(cli, id, host.response, host.size) == CLIENT_ERR);
        }
        assert(host.callbacks == 2 && host.result == CLIENT_ERR && !cli->inbox.request);
        assert(cli->inbox.size == 1 && inbox_find_page(&cli->inbox, 30)->messages == original);
        assert(inbox_find_page(&cli->inbox, 30)->size == 3);
        teardown(cli);
    }
}

static void allocation_and_start_failures(void) {
    for (int failure = 0; failure < 3; failure++) {
        struct Client* cli = setup();
        build_reply(cli, 30, false, failure == 2 ? 9 : 3);
        ContextID id = start(cli, 0, 64 * 1024);
        client_poll(cli);
        allocations_before_failure = failure == 0 ? 0 : 1;
        assert(test_parse_response(cli, id, host.response, host.size) == CLIENT_ERR);
        assert(!cli->inbox.size && host.callbacks == 1 && host.result == CLIENT_ERR);
        teardown(cli);
    }
    for (int stage = 1; stage <= 3; stage++) {
        struct Client* cli = setup();
        host.reject_stage = stage;
        start(cli, 0, 64 * 1024);
        client_poll(cli);
        assert(host.callbacks == 1 && host.result == CLIENT_ERR && !cli->inbox.request);
        teardown(cli);
    }
    struct Client* cli = setup();
    ContextID id;
    assert(inbox_get_page(cli, 0, 1, completed, &host, &id) == CLIENT_ERR);
    cli->logged_in = false;
    assert(inbox_get_page(cli, 0, 65536, completed, &host, &id) == CLIENT_ERR);
    cli->logged_in = true;
    assert(!host.callbacks && !host.begins);
    id = start(cli, 0, 65536);
    assert(client_cancel_request(cli, id) == CLIENT_OK);
    assert(host.callbacks == 1 && !host.begins);
    teardown(cli);
}

static void submission_completed(struct Client* cli, ContextID id, int result, void* context) {
    assert(context == &host && cli->net.states[id].state == CON_CLOSING);
    host.callbacks++;
    host.result = result;
}

static void signed_invitations_and_replies(void) {
    const int results[] = {CLIENT_PARSE_DONE, CLIENT_DENIED, CLIENT_OUTBOX_FULL, CLIENT_ERR};
    for (int outcome = INBOX_SUBMISSION_QUEUED; outcome <= INBOX_SUBMISSION_RETRY; ++outcome) {
        struct Client* cli = setup();
        cli->contacts.contacts = calloc(1, sizeof(*cli->contacts.contacts));
        assert(cli->contacts.contacts);
        cli->contacts.size = 1;
        Contact* contact = cli->contacts.contacts;
        contact->public_key.b[0] = 11;
        contact->received_permission = (Perm){
            .giver = contact->public_key, .recipient = cli->keys.pub, .kind = PERMISSION_CONTACT,
        };
        contact->issued_contact_permission_hash.b[0] = 12;

        InboxRecord record = {
            .kind = INBOX_FEED_INVITATION,
            .contact_permission = contact->received_permission,
            .invitation = {.sender = cli->keys.pub, .recipient = contact->public_key, .expires_at = 20},
        };
        Perm* reply = NULL;
        ContextID id;
        if (outcome % 2) {
            record.kind = INBOX_FEED_REPLY;
            record.invitation.sender = contact->public_key;
            record.invitation.recipient = cli->keys.pub;
            record.feed_permission = (Perm){
                .giver = cli->keys.pub, .recipient = contact->public_key, .kind = PERMISSION_FEED,
                .contact_hash = contact->issued_contact_permission_hash,
            };
            reply = &record.feed_permission;
            assert(inbox_submit(cli, &record.invitation, reply, 10, submission_completed, &host, &id) ==
                   CLIENT_DENIED);
            contact->issued_feed_permission_hashes = malloc(sizeof(HashT));
            assert(contact->issued_feed_permission_hashes);
            contact->issued_feed_permission_hashes[0] = hash_perm(reply);
            contact->issued_feed_permission_count = 1;
        }
        assert(inbox_submit(cli, &record.invitation, reply, 20, submission_completed, &host, &id) ==
               CLIENT_DENIED);
        assert(!host.callbacks && !host.begins);
        host.submission_size = marshal_inbox_record(host.submission, &record);
        assert(host.submission_size == (reply ? INBOX_REPLY_SIZE : INBOX_INVITATION_SIZE));
        assert(inbox_submit(cli, &record.invitation, reply, 10, submission_completed, &host, &id) ==
               CLIENT_OK);
        memset(&record, 0, sizeof(record));
        marshal_inbox_submission_reply(host.response, (InboxSubmissionStatus)outcome);
        host.size = INBOX_SUBMISSION_REPLY_SIZE;
        client_poll(cli);
        deliver(cli, id, 1);
        assert(host.callbacks == 1 && host.result == results[outcome]);
        teardown(cli);
    }
}

int main(void) {
    newest_first_pages_and_refresh();
    missing_denied_and_empty_blocks();
    malformed_and_interrupted_responses();
    allocation_and_start_failures();
    signed_invitations_and_replies();
    return 0;
}
