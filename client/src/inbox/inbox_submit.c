/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "client.h"
#include "inbox/inbox_requests.h"
#include "networking/context.h"
#include "networking/dispatch.h"
#include "sz_common/hash.h"
#include <stdlib.h>

typedef struct InboxSubmit {
    uint8_t response[INBOX_SUBMISSION_REPLY_SIZE], received;
    int result;
    InboxSubmitCallback ready;
    void* context;
} InboxSubmit;

static bool contact_has_reply(const Contact* contact, const Perm* reply) {
    if (!hash_is_equal(&reply->contact_hash, &contact->issued_contact_permission_hash)) {
        return false;
    }

    HashT hash = hash_perm(reply);
    for (uint32_t i = 0; i < contact->issued_feed_permission_count; ++i) {
        if (hash_is_equal(&hash, &contact->issued_feed_permission_hashes[i])) {
            return true;
        }
    }
    return false;
}

int inbox_submit(
    struct Client* cli, const FeedInvitation* invitation, const Perm* reply, uint64_t now,
    InboxSubmitCallback ready, void* context, ContextID* id
) {
    if (!cli || !cli->logged_in || !invitation || !ready || !id) {
        return CLIENT_ERR;
    }

    const Key* owner = reply ? &invitation->recipient : &invitation->sender;
    const Key* recipient = reply ? &invitation->sender : &invitation->recipient;
    const Contact* contact = contact_list_find_by_key(&cli->contacts, recipient);
    if (!contact || now >= invitation->expires_at || memcmp(owner->b, cli->keys.pub.b, KEY_SIZE) != 0 ||
        contact->received_permission.kind != PERMISSION_CONTACT ||
        memcmp(contact->received_permission.giver.b, recipient->b, KEY_SIZE) != 0 ||
        memcmp(contact->received_permission.recipient.b, owner->b, KEY_SIZE) != 0) {
        return CLIENT_DENIED;
    }
    if (reply && (reply->kind != PERMISSION_FEED || memcmp(reply->giver.b, owner->b, KEY_SIZE) != 0 ||
                  memcmp(reply->recipient.b, recipient->b, KEY_SIZE) != 0 || !contact_has_reply(contact, reply))) {
        return CLIENT_DENIED;
    }

    InboxRecord record = {
        .kind = reply ? INBOX_FEED_REPLY : INBOX_FEED_INVITATION,
        .contact_permission = contact->received_permission,
        .invitation = *invitation,
    };
    if (reply) {
        record.feed_permission = *reply;
    }
    uint8_t encoded[INBOX_RECORD_MAX_SIZE];
    size_t size = marshal_inbox_record(encoded, &record);
    if (!size) {
        return CLIENT_ERR;
    }

    ContextID request_id = networker_new_context(&cli->net);
    if (!valid_id(request_id)) {
        return CLIENT_CONN_BUSY;
    }
    cli->net.states[request_id].handler_id = HANDLER_ID_INBOX_SUBMIT;
    InboxSubmit* submit = calloc(1, sizeof(*submit));
    cli->net.states[request_id].context = submit;
    Buffer* send = &cli->net.send_buffers[request_id];
    uint32_t total = (uint32_t)(INBOX_SUBMISSION_HEADER_SIZE + size + SIGNATURE_SIZE);
    if (!submit || buffer_ensure_min_cap(&cli->pool, send, total) != CLIENT_OK ||
        sign_inbox_submission(send->b, encoded, size, &cli->keys.priv) != total) {
        networker_close_context(&cli->net, request_id);
        return CLIENT_ERR;
    }

    send->size = total;
    submit->result = CLIENT_ERR;
    submit->ready = ready;
    submit->context = context;
    *id = request_id;
    networker_start_sending(&cli->net, request_id);
    return CLIENT_OK;
}

int inbox_submit_handle_response(
    struct Client* cli, ContextID id, uint8_t* bytes, uint64_t size, uint64_t* consumed
) {
    *consumed = size;
    InboxSubmit* submit = cli->net.states[id].context;
    if (cli->net.states[id].state != CON_RECEIVING || size > sizeof(submit->response) - submit->received) {
        networker_close_context(&cli->net, id);
        return CLIENT_ERR;
    }
    if (size) {
        memcpy(submit->response + submit->received, bytes, size);
    }
    submit->received += (uint8_t)size;
    if (submit->received < sizeof(submit->response)) {
        return CLIENT_OK;
    }

    InboxSubmissionStatus status;
    if (parse_inbox_submission_reply(&status, submit->response, sizeof(submit->response)) == 0) {
        switch (status) {
            case INBOX_SUBMISSION_QUEUED: submit->result = CLIENT_PARSE_DONE; break;
            case INBOX_SUBMISSION_DENIED: submit->result = CLIENT_DENIED; break;
            case INBOX_SUBMISSION_FULL: submit->result = CLIENT_OUTBOX_FULL; break;
            case INBOX_SUBMISSION_RETRY: break;
        }
    }
    int result = submit->result;
    networker_close_context(&cli->net, id);
    return result;
}

CleanupResult inbox_submit_cleanup(struct Client* cli, ContextID id) {
    InboxSubmit* submit = cli->net.states[id].context;
    if (submit) {
        InboxSubmit finished = *submit;
        free(submit);
        if (finished.ready) {
            finished.ready(cli, id, finished.result, finished.context);
        }
    }
    return CLEANUP_DONE;
}
