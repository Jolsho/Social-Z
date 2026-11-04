/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "sz_common/inbox.h"
#include "sz_common/hash.h"

static size_t inbox_record_size(InboxKind kind) {
    switch (kind) {
        case INBOX_FEED_INVITATION:
            return INBOX_INVITATION_SIZE;
        case INBOX_FEED_REPLY:
            return INBOX_REPLY_SIZE;
        case INBOX_VOUCHER:
            return INBOX_VOUCHER_SIZE;
        default:
            return 0;
    }
}

size_t marshal_inbox_record(uint8_t* out, const InboxRecord* record) {
    if (!out || !record) {
        return 0;
    }
    size_t size = inbox_record_size(record->kind);
    if (!size || (record->read != INBOX_UNREAD && record->read != INBOX_READ) ||
        record->contact_permission.kind != PERMISSION_CONTACT ||
        (record->kind != INBOX_FEED_INVITATION && record->feed_permission.kind != PERMISSION_FEED)) {
        return 0;
    }

    out[0] = (uint8_t)((uint16_t)record->kind >> 8);
    out[1] = (uint8_t)record->kind;
    out[2] = (uint8_t)record->read; // Mutable node metadata, not part of the message hash.
    uint8_t* cursor = out + INBOX_RECORD_HEADER_SIZE;
    cursor += marshal_perm(cursor, &record->contact_permission);

    if (record->kind == INBOX_VOUCHER) {
        cursor += marshal_perm(cursor, &record->feed_permission);
        marshal_voucher(cursor, &record->voucher);
    } else {
        marshal_feed_invitation(cursor, &record->invitation);
        if (record->kind == INBOX_FEED_REPLY) {
            marshal_perm(cursor + FEED_INVITATION_SIZE, &record->feed_permission);
        }
    }
    return size;
}

int parse_inbox_record(InboxRecord* out, const uint8_t* bytes, size_t size) {
    if (!out || (!bytes && size)) {
        return -1;
    }
    if (size < 2) {
        return 0;
    }
    InboxKind kind = (InboxKind)(((uint16_t)bytes[0] << 8) | bytes[1]);
    size_t consumed = inbox_record_size(kind);
    if (!consumed) {
        return -1;
    }
    if (size < consumed) {
        return 0;
    }
    if (bytes[2] != INBOX_UNREAD && bytes[2] != INBOX_READ) {
        return -1;
    }

    // Decode into scratch so a malformed later field cannot publish partial state.
    InboxRecord record = {.kind = kind, .read = (InboxReadState)bytes[2]};
    const uint8_t* cursor = bytes + INBOX_RECORD_HEADER_SIZE;
    if (unmarshal_perm(cursor, CONTACT_PERMISSION_SIZE, &record.contact_permission)
        != CONTACT_PERMISSION_SIZE) {
        return -1;
    }
    cursor += CONTACT_PERMISSION_SIZE;

    if (kind == INBOX_VOUCHER) {
        if (unmarshal_perm(cursor, FEED_PERMISSION_SIZE, &record.feed_permission)
            != FEED_PERMISSION_SIZE) {
            return -1;
        }
        if (unmarshal_voucher(cursor + FEED_PERMISSION_SIZE, VOUCHER_SIZE, &record.voucher)
            != VOUCHER_SIZE) {
            return -1;
        }
    } else {
        if (parse_feed_invitation(&record.invitation, cursor, FEED_INVITATION_SIZE) != 0) {
            return -1;
        }
        if (kind == INBOX_FEED_REPLY) {
            cursor += FEED_INVITATION_SIZE;
            if (unmarshal_perm(cursor, FEED_PERMISSION_SIZE, &record.feed_permission)
                != FEED_PERMISSION_SIZE) {
                return -1;
            }
        }
    }

    *out = record;
    return (int)consumed;
}

HashT hash_inbox_record(const InboxRecord* record) {
    static const uint8_t domain[] = "sz/inbox-message";
    uint8_t bytes[INBOX_RECORD_MAX_SIZE];
    size_t size = marshal_inbox_record(bytes, record);
    assert(size);

    Hasher hasher = new_hasher();
    hash_update(&hasher, domain, sizeof(domain) - 1);
    hash_update(&hasher, bytes, 2); // Kind precedes the one-byte read flag, which is skipped.
    hash_update(&hasher, bytes + INBOX_RECORD_HEADER_SIZE, size - INBOX_RECORD_HEADER_SIZE);
    return hash_finalize(&hasher);
}

size_t marshal_inbox_block_header(
    uint8_t out[INBOX_BLOCK_HEADER_SIZE], const InboxBlockHeader* block
) {
    if (!out || !block) {
        return 0;
    }
    out[0] = 0;
    out[1] = 1; // Big-endian block format version 1.
    for (size_t i = 0; i < 8; i++) {
        out[2 + i] = (uint8_t)(block->id >> (56 - 8 * i));
        out[10 + i] = (uint8_t)(block->expires_at >> (56 - 8 * i));
    }
    for (size_t i = 0; i < 4; i++) {
        out[18 + i] = (uint8_t)(block->payload_size >> (24 - 8 * i));
    }
    return INBOX_BLOCK_HEADER_SIZE;
}

int parse_inbox_block_header(InboxBlockHeader* out, const uint8_t* bytes, size_t size) {
    if (!out || (!bytes && size)) {
        return -1;
    }
    if (size < INBOX_BLOCK_HEADER_SIZE) {
        return 0;
    }
    if (bytes[0] != 0 || bytes[1] != 1) {
        return -1;
    }

    InboxBlockHeader block = {0};
    for (size_t i = 0; i < 8; i++) {
        block.id = (block.id << 8) | bytes[2 + i];
        block.expires_at = (block.expires_at << 8) | bytes[10 + i];
    }
    for (size_t i = 0; i < 4; i++) {
        block.payload_size = (block.payload_size << 8) | bytes[18 + i];
    }
    *out = block;
    return INBOX_BLOCK_HEADER_SIZE;
}
