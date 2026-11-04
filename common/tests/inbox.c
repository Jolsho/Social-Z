/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "sz_common/inbox.h"
#include "sz_common/hash.h"
#include <assert.h>

static const Perm contact = {
    .giver = {{22}}, .recipient = {{11}}, .kind = PERMISSION_CONTACT,
    .nonce = {{33}}, .signature = {{44}},
};

static InboxRecord example(InboxKind kind) {
    InboxRecord record = {
        .kind = kind, .read = INBOX_UNREAD, .contact_permission = contact,
        .feed_permission = {
            .giver = contact.giver, .recipient = contact.recipient, .kind = PERMISSION_FEED,
            .nonce = {{55}}, .contact_hash = hash_perm(&contact), .data = {66}, .signature = {{77}},
        },
    };
    if (kind == INBOX_VOUCHER) {
        record.voucher = (Voucher){
            .sender = contact.recipient, .recipient = contact.giver, .package_hash = {{33}},
            .package_size = UINT64_C(0x0102030405060708),
            .expires_at = UINT64_C(0x1112131415161718),
            .permission_hash = hash_perm(&record.feed_permission),
            .encrypted_key = {55}, .signature = {{66}},
        };
    } else {
        record.invitation = (FeedInvitation){
            .sender = contact.recipient, .recipient = contact.giver, .nonce = {{33}},
            .expires_at = UINT64_C(0x0102030405060708), .data = {44}, .signature = {{55}},
        };
        if (kind == INBOX_FEED_REPLY) {
            // The original invitation travelled in the other direction.
            record.invitation.sender = contact.giver;
            record.invitation.recipient = contact.recipient;
            record.feed_permission = (Perm){
                .giver = contact.recipient, .recipient = contact.giver, .kind = PERMISSION_FEED,
                .nonce = {{88}}, .contact_hash = {{99}}, .data = {100}, .signature = {{111}},
            };
        }
    }
    return record;
}

static void expect_encoding(const InboxRecord* record, const uint8_t* expected, size_t size) {
    uint8_t wire[INBOX_RECORD_MAX_SIZE + 1];
    memset(wire, 0xa5, sizeof(wire));
    assert(marshal_inbox_record(wire, record) == size);
    assert(memcmp(wire, expected, size) == 0 && wire[size] == 0xa5);

    InboxRecord decoded;
    assert(parse_inbox_record(&decoded, wire, size + 1) == (int)size);
    memset(wire, 0, sizeof(wire)); // Decoded fields do not borrow incoming storage.
    assert(marshal_inbox_record(wire, &decoded) == size);
    assert(memcmp(wire, expected, size) == 0);
}

static void exact_record_format(void) {
    _Static_assert(INBOX_INVITATION_SIZE == 396 && INBOX_REPLY_SIZE == 705, "Invitation wire sizes");
    _Static_assert(INBOX_VOUCHER_SIZE == 735 && INBOX_RECORD_MAX_SIZE == 735, "Voucher wire size");

    for (int kind = INBOX_FEED_INVITATION; kind <= INBOX_VOUCHER; kind++) {
        InboxRecord record = example((InboxKind)kind);
        record.read = INBOX_READ;
        uint8_t expected[INBOX_RECORD_MAX_SIZE] = {0, (uint8_t)kind, 1};
        assert(marshal_perm(expected + 3, &record.contact_permission) == CONTACT_PERMISSION_SIZE);
        size_t size;
        if (kind == INBOX_VOUCHER) {
            assert(marshal_perm(expected + 141, &record.feed_permission) == FEED_PERMISSION_SIZE);
            assert(marshal_voucher(expected + 450, &record.voucher) == VOUCHER_SIZE);
            size = INBOX_VOUCHER_SIZE;
        } else {
            assert(marshal_feed_invitation(expected + 141, &record.invitation) == 0);
            size = INBOX_INVITATION_SIZE;
            if (kind == INBOX_FEED_REPLY) {
                assert(marshal_perm(expected + 396, &record.feed_permission) == FEED_PERMISSION_SIZE);
                size = INBOX_REPLY_SIZE;
            }
        }
        expect_encoding(&record, expected, size);
        record.read = INBOX_UNREAD;
        expected[2] = 0;
        expect_encoding(&record, expected, size);
    }
}

static void message_identities_exclude_read_state(void) {
    static const uint8_t domain[] = "sz/inbox-message";
    for (int kind = INBOX_FEED_INVITATION; kind <= INBOX_VOUCHER; kind++) {
        InboxRecord record = example((InboxKind)kind);
        HashT identity = hash_inbox_record(&record);
        uint8_t wire[INBOX_RECORD_MAX_SIZE];
        size_t size = marshal_inbox_record(wire, &record);
        Hasher hasher = new_hasher();
        hash_update(&hasher, domain, sizeof(domain) - 1);
        hash_update(&hasher, wire, 2);
        hash_update(&hasher, wire + 3, size - 3);
        HashT expected = hash_finalize(&hasher);
        assert(hash_is_equal(&identity, &expected));

        record.read = INBOX_READ;
        HashT changed = hash_inbox_record(&record);
        assert(hash_is_equal(&identity, &changed));
        assert(marshal_inbox_record(wire, &record) == size && wire[2] == 1);

        // Every structurally valid permission/payload byte, including signatures, affects identity.
        for (size_t i = 3; i < size; i++) {
            wire[i] ^= 1;
            InboxRecord decoded;
            if (parse_inbox_record(&decoded, wire, size) == (int)size) {
                changed = hash_inbox_record(&decoded);
                assert(!hash_is_equal(&identity, &changed));
            }
            wire[i] ^= 1;
        }
        if (kind == INBOX_FEED_INVITATION) {
            // Unused FEED storage must affect neither the encoding nor message identity.
            memset(&record.feed_permission, 0xa5, sizeof(record.feed_permission));
            changed = hash_inbox_record(&record);
            assert(hash_is_equal(&identity, &changed));
            record.kind = INBOX_FEED_REPLY;
            record.feed_permission = example(INBOX_FEED_REPLY).feed_permission;
            changed = hash_inbox_record(&record);
            assert(!hash_is_equal(&identity, &changed));
        }
    }
}

static void partial_and_invalid_records(void) {
    InboxRecord output;
    memset(&output, 0xa5, sizeof(output));
    uint8_t before[sizeof(output)];
    memcpy(before, &output, sizeof(output));
    uint8_t wire[INBOX_RECORD_MAX_SIZE];
    for (int kind = INBOX_FEED_INVITATION; kind <= INBOX_VOUCHER; kind++) {
        InboxRecord record = example((InboxKind)kind);
        size_t size = marshal_inbox_record(wire, &record);
        for (size_t available = 0; available < size; available++) {
            assert(parse_inbox_record(&output, wire, available) == 0);
            assert(memcmp(&output, before, sizeof(output)) == 0);
        }

        // Mutating the read byte or a nested prefix must not publish partial output.
        const size_t common_fields[] = {2, 67, 68};
        for (size_t i = 0; i < sizeof(common_fields) / sizeof(common_fields[0]); i++) {
            wire[common_fields[i]] ^= 0x80;
            assert(parse_inbox_record(&output, wire, size) == -1);
            assert(memcmp(&output, before, sizeof(output)) == 0);
            wire[common_fields[i]] ^= 0x80;
        }
        wire[68] = PERMISSION_FEED;
        assert(parse_inbox_record(&output, wire, size) == -1);
        wire[68] = PERMISSION_CONTACT;

        size_t payload = kind == INBOX_VOUCHER ? 450 : 141;
        for (size_t i = 0; i < 4; i++) {
            wire[payload + i] ^= 0x80;
            assert(parse_inbox_record(&output, wire, size) == -1);
            assert(memcmp(&output, before, sizeof(output)) == 0);
            wire[payload + i] ^= 0x80;
        }
        if (kind != INBOX_FEED_INVITATION) {
            size_t permission = kind == INBOX_VOUCHER ? 141 : 396;
            wire[permission + 65] = PERMISSION_CONTACT;
            assert(parse_inbox_record(&output, wire, size) == -1);
            assert(memcmp(&output, before, sizeof(output)) == 0);
        }
    }

    const uint16_t invalid[] = {0, 4, 256, UINT16_MAX}; // Old standalone PERMISSION=4 is gone.
    for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); i++) {
        wire[0] = (uint8_t)(invalid[i] >> 8);
        wire[1] = (uint8_t)invalid[i];
        assert(parse_inbox_record(&output, wire, 2) == -1);
        assert(memcmp(&output, before, sizeof(output)) == 0);
    }
    assert(parse_inbox_record(&output, NULL, 0) == 0);
    assert(parse_inbox_record(&output, NULL, 1) == -1);
    assert(parse_inbox_record(NULL, wire, sizeof(wire)) == -1);
}

static void rejected_record_writes(void) {
    uint8_t wire[INBOX_RECORD_MAX_SIZE], before[INBOX_RECORD_MAX_SIZE];
    memset(wire, 0xa5, sizeof(wire));
    memcpy(before, wire, sizeof(wire));
    for (int scenario = 0; scenario < 7; scenario++) {
        InboxRecord record = example(INBOX_FEED_REPLY);
        if (scenario == 0) {
            record.kind = (InboxKind)4;
        } else if (scenario == 1) {
            record.read = (InboxReadState)2;
        } else if (scenario == 2) {
            record.read = (InboxReadState)-1;
        } else if (scenario == 3) {
            record.contact_permission.kind = PERMISSION_FEED;
        } else if (scenario == 4) {
            record.contact_permission.kind = (PermissionKind)0;
        } else if (scenario == 5) {
            record.feed_permission.kind = PERMISSION_CONTACT;
        } else {
            record.kind = INBOX_VOUCHER;
            record.feed_permission.kind = (PermissionKind)0;
        }
        assert(marshal_inbox_record(wire, &record) == 0);
        assert(memcmp(wire, before, sizeof(wire)) == 0);
    }
    assert(marshal_inbox_record(wire, NULL) == 0);
    InboxRecord record = example(INBOX_VOUCHER);
    assert(marshal_inbox_record(NULL, &record) == 0);
}

static void exact_block_header_format(void) {
    _Static_assert(INBOX_BLOCK_HEADER_SIZE == 22, "Block header wire size");
    InboxBlockHeader block = {
        .id = UINT64_C(0x0102030405060708),
        .expires_at = UINT64_C(0x1112131415161718), .payload_size = UINT32_C(0x21222324),
    };
    const uint8_t expected[] = {
        0, 1, 1, 2, 3, 4, 5, 6, 7, 8,
        0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x21, 0x22, 0x23, 0x24,
    };
    uint8_t bytes[INBOX_BLOCK_HEADER_SIZE + 1];
    memset(bytes, 0xa5, sizeof(bytes));
    assert(marshal_inbox_block_header(bytes, &block) == sizeof(expected));
    assert(memcmp(bytes, expected, sizeof(expected)) == 0 && bytes[sizeof(expected)] == 0xa5);
    InboxBlockHeader parsed = {0};
    assert(parse_inbox_block_header(&parsed, bytes, sizeof(bytes)) == INBOX_BLOCK_HEADER_SIZE);
    assert(parsed.id == block.id && parsed.expires_at == block.expires_at);
    assert(parsed.payload_size == block.payload_size);

    memset(&parsed, 0xa5, sizeof(parsed));
    uint8_t before[sizeof(parsed)];
    memcpy(before, &parsed, sizeof(parsed));
    for (size_t size = 0; size < INBOX_BLOCK_HEADER_SIZE; size++) {
        assert(parse_inbox_block_header(&parsed, bytes, size) == 0);
        assert(memcmp(&parsed, before, sizeof(parsed)) == 0);
    }
    for (size_t i = 0; i < 2; i++) {
        bytes[i] ^= 1;
        assert(parse_inbox_block_header(&parsed, bytes, sizeof(bytes)) == -1);
        assert(memcmp(&parsed, before, sizeof(parsed)) == 0);
        bytes[i] ^= 1;
    }
    assert(parse_inbox_block_header(&parsed, NULL, 0) == 0);
    assert(parse_inbox_block_header(&parsed, NULL, INBOX_BLOCK_HEADER_SIZE) == -1);
    assert(parse_inbox_block_header(NULL, bytes, sizeof(bytes)) == -1);
    assert(marshal_inbox_block_header(NULL, &block) == 0);
    assert(marshal_inbox_block_header(bytes, NULL) == 0);

    const uint64_t values[] = {0, UINT64_C(0x100000000), UINT64_MAX};
    for (size_t i = 0; i < sizeof(values) / sizeof(values[0]); i++) {
        block = (InboxBlockHeader){.id = values[i], .expires_at = values[i], .payload_size = UINT32_MAX};
        assert(marshal_inbox_block_header(bytes, &block) == INBOX_BLOCK_HEADER_SIZE);
        assert(parse_inbox_block_header(&parsed, bytes, sizeof(bytes)) == INBOX_BLOCK_HEADER_SIZE);
        memset(bytes, 0, sizeof(bytes));
        assert(parsed.id == values[i] && parsed.expires_at == values[i]);
        assert(parsed.payload_size == UINT32_MAX);
    }
}

// Example consumer: never let record parsing cross its block's declared byte boundary.
// Returns record count for a complete snapshot, or -1 for malformed/truncated framing.
static int count_snapshot_records(const uint8_t* bytes, size_t size) {
    size_t cursor = 0;
    int count = 0;
    while (cursor < size) {
        InboxBlockHeader block;
        int consumed = parse_inbox_block_header(&block, bytes + cursor, size - cursor);
        if (consumed <= 0) {
            return -1;
        }
        cursor += (size_t)consumed;
        if (block.payload_size > size - cursor) {
            return -1;
        }
        size_t end = cursor + block.payload_size;
        while (cursor < end) {
            InboxRecord record;
            consumed = parse_inbox_record(&record, bytes + cursor, end - cursor);
            if (consumed <= 0) {
                return -1;
            }
            cursor += (size_t)consumed;
            count++;
        }
    }
    return count;
}

static void self_contained_messages_in_blocks(void) {
    InboxRecord records[] = {
        example(INBOX_FEED_INVITATION), example(INBOX_VOUCHER),
        example(INBOX_FEED_REPLY), example(INBOX_VOUCHER),
    };
    records[3].read = INBOX_READ;
    uint8_t bytes[3 * INBOX_BLOCK_HEADER_SIZE + 4 * INBOX_RECORD_MAX_SIZE];
    size_t cursor = 0, offsets[4], boundaries[3];
    for (size_t b = 0; b < 3; b++) {
        size_t header = cursor;
        cursor += INBOX_BLOCK_HEADER_SIZE;
        size_t count = b < 2 ? 2 : 0;
        for (size_t i = 0; i < count; i++) {
            size_t index = b * 2 + i;
            offsets[index] = cursor;
            cursor += marshal_inbox_record(bytes + cursor, &records[index]);
        }
        InboxBlockHeader block = {.id = b + 1, .expires_at = 1000 + b,
            .payload_size = (uint32_t)(cursor - header - INBOX_BLOCK_HEADER_SIZE)};
        assert(marshal_inbox_block_header(bytes + header, &block) == INBOX_BLOCK_HEADER_SIZE);
        boundaries[b] = cursor;
    }
    assert(count_snapshot_records(bytes, cursor) == 4);
    for (size_t available = 0; available < cursor; available++) {
        int expected = -1;
        if (!available) {
            expected = 0;
        } else if (available == boundaries[0]) {
            expected = 2;
        } else if (available == boundaries[1]) {
            expected = 4;
        }
        assert(count_snapshot_records(bytes, available) == expected);
    }

    InboxRecord first, duplicate, reply;
    assert(parse_inbox_record(&first, bytes + offsets[1], INBOX_VOUCHER_SIZE) == INBOX_VOUCHER_SIZE);
    assert(parse_inbox_record(&duplicate, bytes + offsets[3], INBOX_VOUCHER_SIZE) == INBOX_VOUCHER_SIZE);
    assert(first.read == INBOX_UNREAD && duplicate.read == INBOX_READ);
    HashT identity = hash_inbox_record(&first), same = hash_inbox_record(&duplicate);
    assert(hash_is_equal(&identity, &same));
    assert(parse_inbox_record(&reply, bytes + offsets[2], INBOX_REPLY_SIZE) == INBOX_REPLY_SIZE);
    assert(reply.feed_permission.giver.b[0] == 11 && reply.contact_permission.giver.b[0] == 22);
    assert(reply.feed_permission.contact_hash.b[0] == 99); // Returned permission has an independent parent.

    // A declared boundary inside the last record must not borrow bytes from the next block header.
    InboxBlockHeader block;
    assert(parse_inbox_block_header(&block, bytes, cursor) == INBOX_BLOCK_HEADER_SIZE);
    block.payload_size--;
    assert(marshal_inbox_block_header(bytes, &block) == INBOX_BLOCK_HEADER_SIZE);
    assert(count_snapshot_records(bytes, cursor) == -1);
    block.payload_size += 2;
    assert(marshal_inbox_block_header(bytes, &block) == INBOX_BLOCK_HEADER_SIZE);
    assert(count_snapshot_records(bytes, cursor) == -1);
}

int main(void) {
    exact_record_format();
    message_identities_exclude_read_state();
    partial_and_invalid_records();
    rejected_record_writes();
    exact_block_header_format();
    self_contained_messages_in_blocks();
    return 0;
}
