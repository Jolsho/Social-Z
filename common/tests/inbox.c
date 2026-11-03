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

// A permission Alice returns to Bob is content in Bob's inbox, with a parent at Alice's node.
static const Perm returned_permission = {
    .giver = {{11}}, .recipient = {{22}}, .kind = PERMISSION_FEED,
    .nonce = {{88}}, .contact_hash = {{99}}, .data = {100}, .signature = {{111}},
};

static InboxRecord example(InboxKind kind) {
    Perm feed = {
        .giver = contact.giver, .recipient = contact.recipient, .kind = PERMISSION_FEED,
        .nonce = {{55}}, .contact_hash = hash_perm(&contact), .data = {66}, .signature = {{77}},
    };
    FeedInvitation invitation = {
        .sender = {{11}}, .recipient = {{22}}, .nonce = {{33}},
        .expires_at = UINT64_C(0x0102030405060708), .data = {44}, .signature = {{55}},
    };
    InboxRecord record = {.kind = kind, .authorization_hash = hash_perm(&contact)};
    switch (kind) {
        case INBOX_FEED_INVITATION:
            record.invitation = invitation;
            break;
        case INBOX_FEED_REPLY:
            // Alice returns Bob's original invitation, authenticated by Bob's signature.
            invitation.sender = contact.giver;
            invitation.recipient = contact.recipient;
            record.reply.invitation = invitation;
            record.reply.permission_hash = hash_perm(&returned_permission);
            break;
        case INBOX_VOUCHER:
            record.voucher = (Voucher){
                .sender = {{11}}, .recipient = {{22}}, .package_hash = {{33}},
                .package_size = UINT64_C(0x0102030405060708),
                .expires_at = UINT64_C(0x1112131415161718), .permission_hash = hash_perm(&feed),
                .encrypted_key = {55}, .signature = {{66}},
            };
            break;
        case INBOX_PERMISSION:
            record.permission = feed;
            break;
        default:
            break;
    }
    return record;
}

static void expect_encoding(const InboxRecord* record, const uint8_t* expected, size_t size) {
    uint8_t wire[INBOX_RECORD_MAX_SIZE + 1];
    memset(wire, 0xa5, sizeof(wire));
    assert(marshal_inbox_record(wire, record) == size);
    assert(memcmp(wire, expected, size) == 0);
    assert(wire[size] == 0xa5);

    InboxRecord decoded;
    assert(parse_inbox_record(&decoded, wire, size) == (int)size);
    memset(wire, 0, sizeof(wire)); // No decoded field borrows incoming storage.
    assert(marshal_inbox_record(wire, &decoded) == size);
    assert(memcmp(wire, expected, size) == 0);
}

static void exact_format(void) {
    _Static_assert(INBOX_INVITATION_SIZE == 289 && INBOX_REPLY_SIZE == 321, "Message sizes");
    _Static_assert(INBOX_VOUCHER_SIZE == 287, "Voucher reference is already in its signed payload");
    _Static_assert(INBOX_CONTACT_PERMISSION_SIZE == 140 && INBOX_FEED_PERMISSION_SIZE == 311,
        "Permission record sizes");

    InboxRecord record = example(INBOX_FEED_REPLY);
    uint8_t expected[321] = {0, 2};
    memcpy(expected + 2, record.authorization_hash.b, HASH_SIZE);
    assert(marshal_feed_invitation(expected + 34, &record.reply.invitation) == 0);
    memcpy(expected + 289, record.reply.permission_hash.b, HASH_SIZE);
    expect_encoding(&record, expected, sizeof(expected));

    record = example(INBOX_FEED_INVITATION);
    expected[1] = 1;
    assert(marshal_feed_invitation(expected + 34, &record.invitation) == 0);
    expect_encoding(&record, expected, 289);

    record = example(INBOX_VOUCHER);
    memset(expected, 0, sizeof(expected));
    expected[1] = 3;
    assert(marshal_voucher(expected + 2, &record.voucher) == VOUCHER_SIZE);
    expect_encoding(&record, expected, 287);

    record = example(INBOX_PERMISSION);
    expected[1] = 4;
    assert(marshal_perm(expected + 2, &record.permission) == FEED_PERMISSION_SIZE);
    expect_encoding(&record, expected, 311);
    record.permission = contact;
    assert(marshal_perm(expected + 2, &record.permission) == CONTACT_PERMISSION_SIZE);
    expect_encoding(&record, expected, 140);
}

static void record_identities(void) {
    static const uint8_t domain[] = "sz/inbox-message";
    for (int kind = INBOX_FEED_INVITATION; kind <= INBOX_PERMISSION; kind++) {
        InboxRecord record = example((InboxKind)kind);
        HashT identity = hash_inbox_record(&record);
        if (kind == INBOX_PERMISSION) {
            HashT expected = hash_perm(&record.permission);
            assert(hash_is_equal(&identity, &expected));
            record.permission.signature.b[0] ^= 1;
            expected = hash_inbox_record(&record);
            assert(hash_is_equal(&identity, &expected)); // Permission references use the signing hash.
            record.permission = contact;
            expected = hash_perm(&contact);
            identity = hash_inbox_record(&record);
            assert(hash_is_equal(&identity, &expected));
            continue;
        }

        uint8_t wire[INBOX_RECORD_MAX_SIZE];
        size_t size = marshal_inbox_record(wire, &record);
        Hasher hasher = new_hasher();
        hash_update(&hasher, domain, sizeof(domain) - 1);
        hash_update(&hasher, wire, size);
        HashT expected = hash_finalize(&hasher);
        assert(hash_is_equal(&identity, &expected));

        // The same payload under another admission permission is a different queued message.
        if (kind == INBOX_VOUCHER) {
            record.voucher.permission_hash.b[0] ^= 1;
        } else {
            record.authorization_hash.b[0] ^= 1;
        }
        HashT changed = hash_inbox_record(&record);
        assert(!hash_is_equal(&identity, &changed));
        if (kind == INBOX_FEED_REPLY) {
            record = example(INBOX_FEED_REPLY);
            record.reply.permission_hash.b[0] ^= 1;
            changed = hash_inbox_record(&record);
            assert(!hash_is_equal(&identity, &changed));
        }
    }
}

static void unordered_records_and_offsets(void) {
    InboxRecord records[] = {
        example(INBOX_VOUCHER), example(INBOX_FEED_REPLY), example(INBOX_PERMISSION),
        example(INBOX_FEED_INVITATION), example(INBOX_PERMISSION), example(INBOX_VOUCHER),
        example(INBOX_PERMISSION),
    };
    records[4].permission = contact;
    records[5].voucher.package_hash.b[0]++;
    records[6].permission = returned_permission;
    uint8_t wire[7 * INBOX_RECORD_MAX_SIZE];
    size_t offsets[7], size = 0;
    HashT identities[7];
    for (size_t i = 0; i < 7; i++) {
        offsets[i] = size;
        identities[i] = hash_inbox_record(&records[i]);
        size += marshal_inbox_record(wire + size, &records[i]);
    }

    size_t cursor = 0;
    for (size_t i = 0; i < 7; i++) {
        InboxRecord parsed;
        assert(cursor == offsets[i]);
        int consumed = parse_inbox_record(&parsed, wire + cursor, size - cursor);
        assert(consumed > 0 && parsed.kind == records[i].kind);
        HashT identity = hash_inbox_record(&parsed);
        assert(hash_is_equal(&identity, &identities[i]));
        cursor += (size_t)consumed;
    }
    assert(cursor == size);

    // Two vouchers share one FEED record; it in turn references the one CONTACT record.
    assert(hash_is_equal(&records[0].voucher.permission_hash, &identities[2]));
    assert(hash_is_equal(&records[5].voucher.permission_hash, &identities[2]));
    assert(hash_is_equal(&records[2].permission.contact_hash, &identities[4]));
    assert(hash_is_equal(&records[1].reply.permission_hash, &identities[6]));
    assert(hash_is_equal(&records[1].authorization_hash, &identities[4]));
    InboxRecord found;
    assert(parse_inbox_record(&found, wire + offsets[2], size - offsets[2]) == INBOX_FEED_PERMISSION_SIZE);
    assert(found.kind == INBOX_PERMISSION && found.permission.kind == PERMISSION_FEED);
}

static void partial_and_invalid_records(void) {
    InboxRecord records[] = {
        example(INBOX_FEED_INVITATION), example(INBOX_FEED_REPLY), example(INBOX_VOUCHER),
        example(INBOX_PERMISSION), example(INBOX_PERMISSION),
    };
    records[4].permission = contact;
    uint8_t wire[INBOX_RECORD_MAX_SIZE];
    InboxRecord output;
    memset(&output, 0xa5, sizeof(output));
    uint8_t before[sizeof(output)];
    memcpy(before, &output, sizeof(before));
    for (size_t i = 0; i < 5; i++) {
        size_t size = marshal_inbox_record(wire, &records[i]);
        for (size_t available = 0; available < size; available++) {
            assert(parse_inbox_record(&output, wire, available) == 0);
            assert(memcmp(&output, before, sizeof(output)) == 0);
        }

        // Corrupt the inner kind/version, including the permission kind used to determine its size.
        size_t header = records[i].kind == INBOX_PERMISSION ? 66
            : records[i].kind == INBOX_VOUCHER ? 2 : 34;
        wire[header] ^= 1;
        assert(parse_inbox_record(&output, wire, size) == -1);
        assert(memcmp(&output, before, sizeof(output)) == 0);
    }

    const uint16_t invalid[] = {0, 5, 256, UINT16_MAX};
    for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); i++) {
        wire[0] = (uint8_t)(invalid[i] >> 8);
        wire[1] = (uint8_t)invalid[i];
        assert(parse_inbox_record(&output, wire, 2) == -1);
        assert(memcmp(&output, before, sizeof(output)) == 0);
    }
    assert(parse_inbox_record(&output, NULL, 0) == 0);
    assert(parse_inbox_record(&output, NULL, 2) == -1);
    assert(parse_inbox_record(NULL, wire, sizeof(wire)) == -1);
}

static void rejected_writes(void) {
    uint8_t wire[INBOX_RECORD_MAX_SIZE], before[INBOX_RECORD_MAX_SIZE];
    memset(wire, 0xa5, sizeof(wire));
    memcpy(before, wire, sizeof(wire));
    InboxRecord record = example((InboxKind)5);
    assert(marshal_inbox_record(wire, &record) == 0);
    assert(memcmp(wire, before, sizeof(wire)) == 0);
    record = example(INBOX_PERMISSION);
    record.permission.kind = (PermissionKind)3;
    assert(marshal_inbox_record(wire, &record) == 0);
    assert(memcmp(wire, before, sizeof(wire)) == 0);
    assert(marshal_inbox_record(wire, NULL) == 0);
    assert(marshal_inbox_record(NULL, &record) == 0);
}

int main(void) {
    exact_format();
    record_identities();
    unordered_records_and_offsets();
    partial_and_invalid_records();
    rejected_writes();
    return 0;
}
