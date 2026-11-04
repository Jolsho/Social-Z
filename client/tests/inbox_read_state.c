/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "response_test.h"
#include "client.h"
#include "inbox/inbox_requests.h"
#include "sz_common/crypto.h"
#include "sz_common/hash.h"
#include <stdlib.h>

static struct {
    Buffer* pending[MAX_CONNS];
    InboxRecord* message;
    InboxReadState original, desired;
    HashT identity;
    size_t begins, writes, callbacks, fetch_callbacks;
    int result, reject_stage;
    bool synchronous, return_in_write, return_on_abort, unload_on_callback;
} host;

static void respond(struct Client* cli, ContextID id, InboxResponseStatus status) {
    uint8_t reply[INBOX_SET_READ_RESPONSE_SIZE];
    InboxResponse response = {.status = status};
    assert(marshal_inbox_response(reply, REQUEST_INBOX_SET_READ, &response) == sizeof(reply));
    assert(test_parse_response(cli, id, reply, sizeof(reply)) ==
           (status == INBOX_RESPONSE_OK ? CLIENT_PARSE_DONE : CLIENT_DENIED));
    memset(reply, 0xdd, sizeof(reply));
}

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
    host.writes++;
    assert(buffer == &cli->net.send_buffers[id] && !host.pending[id]);
    if (host.reject_stage == 2) {
        return CLIENT_ERR;
    }
    Request request = {0};
    assert(buffer->size == INBOX_SET_READ_REQUEST_SIZE);
    assert(parse_request(&request, buffer->b, buffer->size) == 0);
    assert(request.kind == REQUEST_INBOX_SET_READ && verify_inbox_request_signature(&request));
    assert(memcmp(request.data.inbox.owner.b, cli->keys.pub.b, KEY_SIZE) == 0);
    assert(hash_is_equal(&request.data.inbox.message_hash, &host.identity));
    assert(request.data.inbox.read == host.desired && host.message->read == host.original);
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
        respond(cli, id, INBOX_RESPONSE_OK);
    }
    return CLIENT_OK;
}

void request_abort(struct Client* cli, ContextID id) {
    if (host.return_on_abort) {
        return_pending(cli, id);
    }
}

static void completed(struct Client* cli, ContextID id, int result, void* context) {
    assert(context == &host && !cli->inbox.request);
    assert(cli->net.states[id].state == CON_CLOSING);
    host.callbacks++;
    host.result = result;
    assert(host.message->read == (result == CLIENT_PARSE_DONE ? host.desired : host.original));
    HashT identity = hash_inbox_record(host.message);
    assert(hash_is_equal(&identity, &host.identity));
    if (host.unload_on_callback) {
        inbox_remove_page(&cli->inbox, 30);
        host.message = NULL;
    }
}

static void fetch_completed(
    struct Client* cli, ContextID id, const InboxPage* page, int result, void* context
) {
    (void)id;
    assert(context == &host && !cli->inbox.request && !page && result == CLIENT_ERR);
    host.fetch_callbacks++;
}

static struct Client* setup(InboxReadState original, InboxReadState desired) {
    memset(&host, 0, sizeof(host));
    struct Client* cli = init_client(0);
    assert(cli && new_keypair(&cli->keys) == 0);
    cli->logged_in = true;
    InboxPage page = {.block = {.id = 30, .expires_at = 3000, .payload_size = INBOX_INVITATION_SIZE},
        .size = 1, .cap = 1, .messages = malloc(sizeof(InboxRecord))};
    assert(page.messages);
    *page.messages = (InboxRecord){.kind = INBOX_FEED_INVITATION, .read = original,
        .contact_permission = {.giver = cli->keys.pub, .recipient = {{11}},
            .kind = PERMISSION_CONTACT, .nonce = {{33}}, .signature = {{44}}},
        .invitation = {.sender = {{11}}, .recipient = cli->keys.pub,
            .nonce = {{33}}, .expires_at = 2000, .data = {44}, .signature = {{55}}},
    };
    assert(inbox_store_page(&cli->inbox, &page) == CLIENT_OK);
    host.message = &inbox_find_page(&cli->inbox, 30)->messages[0];
    host.identity = hash_inbox_record(host.message);
    host.original = original;
    host.desired = desired;
    return cli;
}

static ContextID start(struct Client* cli) {
    ContextID id;
    assert(inbox_set_read(cli, host.message, host.desired, completed, &host, &id) == CLIENT_OK);
    assert(cli->inbox.request == id && host.message->read == host.original);
    return id;
}

static void teardown(struct Client* cli) {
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

static void acknowledged_updates(void) {
    for (int scenario = 0; scenario < 6; scenario++) {
        InboxReadState original = scenario == 1 || scenario == 2 ? INBOX_READ : INBOX_UNREAD;
        InboxReadState desired = scenario == 1 ? INBOX_UNREAD : INBOX_READ;
        struct Client* cli = setup(original, desired);
        host.synchronous = scenario == 3;
        host.return_in_write = scenario == 4;
        host.unload_on_callback = scenario == 5;
        ContextID id = start(cli), ignored;
        assert(!host.begins && !host.callbacks);
        assert(inbox_set_read(cli, host.message, desired, completed, &host, &ignored) == CLIENT_CONN_BUSY);
        assert(inbox_get_page(cli, 0, 65536, fetch_completed, &host, &ignored) == CLIENT_CONN_BUSY);
        client_poll(cli);
        assert(host.begins == 1 && host.writes == 1); // Matching cached flags still submit to the node.
        if (!host.synchronous) {
            InboxResponse response = {.status = INBOX_RESPONSE_OK};
            uint8_t reply[INBOX_SET_READ_RESPONSE_SIZE];
            marshal_inbox_response(reply, REQUEST_INBOX_SET_READ, &response);
            for (size_t i = 0; i < sizeof(reply); i++) {
                assert(test_parse_response(cli, id, reply + i, 1) ==
                       (i + 1 == sizeof(reply) ? CLIENT_PARSE_DONE : CLIENT_OK));
                reply[i] = 0xdd;
                if (i + 1 < sizeof(reply)) {
                    assert(host.message->read == original && !host.callbacks);
                }
            }
        }
        assert(host.callbacks == 1 && host.result == CLIENT_PARSE_DONE);
        if (!host.return_in_write) {
            assert(host.pending[id] && cli->net.states[id].state == CON_CLOSING);
        }
        if (host.unload_on_callback) {
            assert(!cli->inbox.size);
        }
        teardown(cli);
    }
}

static void failed_updates_preserve_flags(void) {
    for (int scenario = 0; scenario < 9; scenario++) {
        struct Client* cli = setup(INBOX_UNREAD, INBOX_READ);
        ContextID id = start(cli);
        client_poll(cli);
        int expected = CLIENT_ERR;
        if (scenario == 0) {
            respond(cli, id, INBOX_RESPONSE_DENIED);
            expected = CLIENT_DENIED;
        } else if (scenario == 1 || scenario == 2) {
            if (scenario == 1) {
                assert(client_request_failed(cli, id) == CLIENT_ERR);
            } else {
                host.return_on_abort = true;
                assert(client_cancel_request(cli, id) == CLIENT_OK);
            }
        } else {
            InboxResponse response = {.status = INBOX_RESPONSE_OK};
            uint8_t reply[INBOX_SET_READ_RESPONSE_SIZE + 1] = {0};
            marshal_inbox_response(reply, REQUEST_INBOX_SET_READ, &response);
            if (scenario == 3) {
                reply[3] = REQUEST_INBOX_GET;
            } else if (scenario == 4) {
                reply[5] = 99;
            } else if (scenario == 5) {
                reply[1] = 2;
            }
            if (scenario == 6) {
                assert(test_parse_response(cli, id, reply, sizeof(reply)) == CLIENT_ERR);
            } else if (scenario >= 7) {
                assert(test_parse_response(cli, id, reply, 3) == CLIENT_OK);
                assert(!host.callbacks && host.message->read == INBOX_UNREAD);
                if (scenario == 7) {
                    assert(client_request_failed(cli, id) == CLIENT_ERR);
                } else {
                    assert(client_cancel_request(cli, id) == CLIENT_OK);
                }
            } else {
                assert(test_parse_response(cli, id, reply, INBOX_SET_READ_RESPONSE_SIZE) == CLIENT_ERR);
            }
        }
        assert(host.callbacks == 1 && host.result == expected && host.message->read == INBOX_UNREAD);

        // Retry can use a new context while an old host-held request buffer is still outstanding.
        ContextID retry = start(cli);
        client_poll(cli);
        respond(cli, retry, INBOX_RESPONSE_OK);
        assert(host.callbacks == 2 && host.message->read == INBOX_READ);
        return_pending(cli, id);
        teardown(cli);
    }
}

static void setup_failures_and_fetch_serialization(void) {
    for (int stage = 1; stage <= 3; stage++) {
        struct Client* cli = setup(INBOX_READ, INBOX_UNREAD);
        host.reject_stage = stage;
        start(cli);
        client_poll(cli);
        assert(host.callbacks == 1 && host.result == CLIENT_ERR && host.message->read == INBOX_READ);
        teardown(cli);
    }
    struct Client* cli = setup(INBOX_UNREAD, INBOX_READ);
    ContextID id;
    assert(inbox_set_read(cli, host.message, (InboxReadState)2, completed, &host, &id) == CLIENT_ERR);
    cli->logged_in = false;
    assert(inbox_set_read(cli, host.message, INBOX_READ, completed, &host, &id) == CLIENT_ERR);
    cli->logged_in = true;
    KeyPair keys = cli->keys;
    memset(cli->keys.priv.b, 0, sizeof(cli->keys.priv.b));
    assert(inbox_set_read(cli, host.message, INBOX_READ, completed, &host, &id) == CLIENT_ERR);
    cli->keys = keys;
    assert(!host.callbacks && !host.begins && !cli->inbox.request);

    assert(inbox_get_page(cli, 0, 65536, fetch_completed, &host, &id) == CLIENT_OK);
    ContextID ignored;
    assert(inbox_set_read(cli, host.message, INBOX_READ, completed, &host, &ignored) == CLIENT_CONN_BUSY);
    assert(client_cancel_request(cli, id) == CLIENT_OK && host.fetch_callbacks == 1);
    id = start(cli);
    assert(client_cancel_request(cli, id) == CLIENT_OK);
    assert(host.callbacks == 1 && !host.begins && host.message->read == INBOX_UNREAD);
    teardown(cli);
}

int main(void) {
    acknowledged_updates();
    failed_updates_preserve_flags();
    setup_failures_and_fetch_serialization();
    return 0;
}
