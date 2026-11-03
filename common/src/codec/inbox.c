/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "sz_common/inbox.h"
#include "sz_common/hash.h"

size_t marshal_inbox_record(uint8_t* out, const InboxRecord* record) {
    if (!out || !record) {
        return 0;
    }

    size_t size;
    switch (record->kind) {
        case INBOX_FEED_INVITATION:
            memcpy(out + 2, record->authorization_hash.b, HASH_SIZE);
            marshal_feed_invitation(out + 34, &record->invitation);
            size = INBOX_INVITATION_SIZE;
            break;
        case INBOX_FEED_REPLY:
            memcpy(out + 2, record->authorization_hash.b, HASH_SIZE);
            marshal_feed_invitation(out + 34, &record->reply.invitation);
            memcpy(out + INBOX_INVITATION_SIZE, record->reply.permission_hash.b, HASH_SIZE);
            size = INBOX_REPLY_SIZE;
            break;
        case INBOX_VOUCHER:
            marshal_voucher(out + 2, &record->voucher);
            size = INBOX_VOUCHER_SIZE;
            break;
        case INBOX_PERMISSION:
            size = marshal_perm(out + 2, &record->permission);
            if (!size) {
                return 0;
            }
            size += 2;
            break;
        default:
            return 0;
    }

    out[0] = (uint8_t)((uint16_t)record->kind >> 8);
    out[1] = (uint8_t)record->kind;
    return size;
}

int parse_inbox_record(InboxRecord* out, const uint8_t* bytes, size_t size) {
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
        case INBOX_PERMISSION: {
            // The inner permission kind follows its two keys, after this record's kind prefix.
            if (size < 68) {
                return 0;
            }
            uint16_t permission_kind = ((uint16_t)bytes[66] << 8) | bytes[67];
            if (permission_kind == PERMISSION_CONTACT) {
                consumed = INBOX_CONTACT_PERMISSION_SIZE;
            } else if (permission_kind == PERMISSION_FEED) {
                consumed = INBOX_FEED_PERMISSION_SIZE;
            } else {
                return -1;
            }
            break;
        }
        default:
            return -1;
    }
    if (size < (size_t)consumed) {
        return 0;
    }

    // Copy one record only. References need not be resolved or earlier in the input.
    InboxRecord record = {.kind = (InboxKind)kind};
    if (kind == INBOX_PERMISSION) {
        if (!unmarshal_perm(bytes + 2, consumed - 2, &record.permission)) {
            return -1;
        }
    } else if (kind == INBOX_VOUCHER) {
        if (!unmarshal_voucher(bytes + 2, VOUCHER_SIZE, &record.voucher)) {
            return -1;
        }
    } else {
        memcpy(record.authorization_hash.b, bytes + 2, HASH_SIZE);
        FeedInvitation* invitation = kind == INBOX_FEED_REPLY
            ? &record.reply.invitation : &record.invitation;
        // 34 bytes precede the invitation: kind:u16 and admission permission hash:32.
        if (parse_feed_invitation(invitation, bytes + 34, FEED_INVITATION_SIZE) != 0) {
            return -1;
        }
        if (kind == INBOX_FEED_REPLY) {
            memcpy(record.reply.permission_hash.b, bytes + INBOX_INVITATION_SIZE, HASH_SIZE);
        }
    }

    *out = record;
    return consumed;
}

HashT hash_inbox_record(const InboxRecord* record) {
    if (record->kind == INBOX_PERMISSION) {
        return hash_perm(&record->permission);
    }

    static const uint8_t domain[] = "sz/inbox-message";
    uint8_t bytes[INBOX_RECORD_MAX_SIZE];
    size_t size = marshal_inbox_record(bytes, record);
    Hasher hasher = new_hasher();
    hash_update(&hasher, domain, sizeof(domain) - 1);
    hash_update(&hasher, bytes, size);
    return hash_finalize(&hasher);
}
