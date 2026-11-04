/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "client.h"
#include "inbox/inbox_requests.h"
#include "networking/context.h"
#include "networking/dispatch.h"
#include <stdlib.h>

typedef struct InboxReadUpdate {
    InboxRecord* message; // Inbox edits remain serialized until completion; this view cannot move.
    InboxReadState read;
    uint8_t reply[INBOX_SET_READ_RESPONSE_SIZE], received;
    int result;
    InboxReadCallback ready;
    void* context;
} InboxReadUpdate;

CleanupResult inbox_read_state_cleanup(struct Client* cli, ContextID id) {
    InboxReadUpdate* update = cli->net.states[id].context;
    if (update) {
        InboxReadUpdate saved = *update;
        free(update);
        cli->inbox.request = 0;
        if (saved.ready) {
            saved.ready(cli, id, saved.result, saved.context);
        }
    }
    return CLEANUP_DONE;
}

int inbox_set_read(
    struct Client* cli, InboxRecord* message, InboxReadState read,
    InboxReadCallback ready, void* context, ContextID* id
) {
    if (!cli || !cli->logged_in || !message || !ready || !id ||
        (read != INBOX_UNREAD && read != INBOX_READ)) {
        return CLIENT_ERR;
    }
    if (cli->inbox.request) {
        return CLIENT_CONN_BUSY;
    }
    ContextID request_id = networker_new_context(&cli->net);
    if (!valid_id(request_id)) {
        return CLIENT_CONN_BUSY;
    }
    cli->net.states[request_id].handler_id = HANDLER_ID_INBOX_READ_STATE;
    InboxReadUpdate* update = calloc(1, sizeof(*update));
    cli->net.states[request_id].context = update;
    if (!update) {
        networker_close_context(&cli->net, request_id);
        return CLIENT_ERR;
    }
    update->message = message;
    update->read = read;
    update->result = CLIENT_ERR;

    // The hash excludes read/unread, so either flag addresses the same stored message.
    Request request = {.kind = REQUEST_INBOX_SET_READ, .data.inbox = {
        .owner = cli->keys.pub, .message_hash = hash_inbox_record(message), .read = read,
    }};
    Buffer* buffer = &cli->net.send_buffers[request_id];
    if (sign_inbox_request(&request, &cli->keys.priv) != 0 ||
        buffer_ensure_min_cap(&cli->pool, buffer, INBOX_SET_READ_REQUEST_SIZE) != CLIENT_OK) {
        networker_close_context(&cli->net, request_id);
        return CLIENT_ERR;
    }
    buffer->size = (uint32_t)marshal_inbox_request(buffer->b, &request);

    update->ready = ready;
    update->context = context;
    cli->inbox.request = request_id;
    *id = request_id;
    networker_start_sending(&cli->net, request_id);
    return CLIENT_OK;
}

int inbox_read_state_handle_response(
    struct Client* cli, ContextID id, uint8_t* bytes, uint64_t size, uint64_t* consumed
) {
    *consumed = size;
    InboxReadUpdate* update = cli->net.states[id].context;
    if (cli->net.states[id].state == CON_RECEIVING &&
        size <= sizeof(update->reply) - update->received) {
        if (size) {
            memcpy(update->reply + update->received, bytes, size);
        }
        update->received += (uint8_t)size;
        if (update->received < sizeof(update->reply)) {
            return CLIENT_OK;
        }

        InboxResponse response;
        if (parse_inbox_response(&response, REQUEST_INBOX_SET_READ,
                                 update->reply, sizeof(update->reply)) == 0) {
            if (response.status == INBOX_RESPONSE_OK) {
                update->message->read = update->read;
                update->result = CLIENT_PARSE_DONE;
            } else {
                update->result = CLIENT_DENIED;
            }
        }
    }
    int result = update->result;
    networker_close_context(&cli->net, id);
    return result;
}
