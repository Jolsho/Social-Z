/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "sz_common/inbox.h"

size_t marshal_inbox_message(uint8_t* out, const InboxMessage* message) {
    if (!out || !message) {
        return 0;
    }
    size_t size;
    switch (message->kind) {
        case INBOX_FEED_INVITATION:
            size = INBOX_INVITATION_SIZE;
            break;
        case INBOX_FEED_REPLY:
            if (message->permission.kind != PERMISSION_FEED) {
                return 0;
            }
            size = INBOX_REPLY_SIZE;
            break;
        case INBOX_VOUCHER:
            size = INBOX_VOUCHER_SIZE;
            break;
        default:
            return 0;
    }

    out[0] = (uint8_t)((uint16_t)message->kind >> 8);
    out[1] = (uint8_t)message->kind;
    if (message->kind == INBOX_VOUCHER) {
        marshal_voucher(out + 2, &message->voucher);
    } else {
        marshal_feed_invitation(out + 2, &message->invitation);
        if (message->kind == INBOX_FEED_REPLY) {
            marshal_perm(out + INBOX_INVITATION_SIZE, &message->permission);
        }
    }
    return size;
}

int parse_inbox_message(InboxMessage* out, const uint8_t* bytes, size_t size) {
    if (!out || (!bytes && size)) {
        return -1;
    }
    if (size < 2) {
        return 0;
    }
    uint16_t kind = ((uint16_t)bytes[0] << 8) | bytes[1];
    int consumed;
    switch (kind) {
        case INBOX_FEED_INVITATION:
            consumed = INBOX_INVITATION_SIZE;
            break;
        case INBOX_FEED_REPLY:
            consumed = INBOX_REPLY_SIZE;
            break;
        case INBOX_VOUCHER:
            consumed = INBOX_VOUCHER_SIZE;
            break;
        default:
            return -1;
    }
    if (size < (size_t)consumed) {
        return 0;
    }

    // Decode into a draft so an invalid payload cannot install a partial message.
    InboxMessage message = {.kind = (InboxKind)kind};
    if (kind == INBOX_VOUCHER) {
        if (!unmarshal_voucher(bytes + 2, VOUCHER_SIZE, &message.voucher)) {
            return -1;
        }
    } else {
        if (parse_feed_invitation(&message.invitation, bytes + 2, FEED_INVITATION_SIZE) != 0) {
            return -1;
        }
        if (kind == INBOX_FEED_REPLY &&
            (unmarshal_perm(bytes + INBOX_INVITATION_SIZE, FEED_PERMISSION_SIZE,
                            &message.permission) != FEED_PERMISSION_SIZE ||
             message.permission.kind != PERMISSION_FEED)) {
            return -1;
        }
    }
    *out = message;
    return consumed;
}
