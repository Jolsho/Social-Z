/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "sz_common/inbox.h"
#include <assert.h>

static InboxMessage example(InboxKind kind) {
    InboxMessage message = {.kind = kind, .permission.kind = PERMISSION_FEED};
    if (kind == INBOX_VOUCHER) {
        message.voucher = (Voucher){
            .sender = {{11}}, .recipient = {{22}}, .package_hash = {{33}},
            .package_size = UINT64_C(0x0102030405060708),
            .expires_at = UINT64_C(0x1112131415161718), .permission_hash = {{44}},
            .encrypted_key = {55}, .signature = {{66}},
        };
        return message;
    }

    message.invitation.sender.b[0] = 11;
    message.invitation.recipient.b[0] = 22;
    message.invitation.nonce.b[0] = 33;
    message.invitation.expires_at = UINT64_C(0x0102030405060708);
    for (size_t i = 0; i < FEED_INVITATION_DATA_SIZE; i++) {
        message.invitation.data[i] = (uint8_t)i;
    }
    message.invitation.signature.b[0] = 44;
    message.permission.giver = message.invitation.recipient;
    message.permission.recipient = message.invitation.sender;
    message.permission.nonce.b[0] = 55;
    message.permission.contact_hash.b[0] = 88;
    message.permission.data[0] = 66;
    message.permission.signature.b[0] = 77;
    return message;
}

static void exact_format(void) {
    _Static_assert(INBOX_INVITATION_SIZE == 257 && INBOX_REPLY_SIZE == 566, "Inbox wire sizes");
    InboxMessage message = example(INBOX_FEED_REPLY);
    uint8_t wire[INBOX_REPLY_SIZE], expected[566] = {0, 2};
    expected[3] = 1; // Existing invitation begins after the two-byte inbox kind: version 1, kind 8.
    expected[5] = 8;
    expected[6] = 11;
    expected[38] = 22;
    expected[70] = 33;
    for (size_t i = 0; i < 8; i++) {
        expected[78 + i] = (uint8_t)(i + 1);
    }
    for (size_t i = 0; i < FEED_INVITATION_DATA_SIZE; i++) {
        expected[86 + i] = (uint8_t)i;
    }
    expected[193] = 44;
    expected[257] = 22; // Canonical FEED permission follows the original invitation.
    expected[289] = 11;
    expected[322] = 2;
    expected[323] = 55;
    expected[331] = 88; // Public parent contact hash precedes the encrypted body.
    expected[363] = 66;
    expected[502] = 77;
    assert(marshal_inbox_message(wire, &message) == sizeof(wire));
    assert(memcmp(wire, expected, sizeof(wire)) == 0);

    InboxMessage decoded = {0};
    assert(parse_inbox_message(&decoded, wire, sizeof(wire)) == (int)sizeof(wire));
    memset(wire, 0, sizeof(wire)); // Parsed messages own their copied fields, including ciphertext.
    assert(marshal_inbox_message(wire, &decoded) == sizeof(wire));
    assert(memcmp(wire, expected, sizeof(wire)) == 0);

    message.kind = INBOX_FEED_INVITATION;
    expected[1] = 1;
    assert(marshal_inbox_message(wire, &message) == INBOX_INVITATION_SIZE);
    assert(memcmp(wire, expected, INBOX_INVITATION_SIZE) == 0);
    assert(parse_inbox_message(&decoded, wire, INBOX_INVITATION_SIZE) == INBOX_INVITATION_SIZE);
    assert(decoded.kind == INBOX_FEED_INVITATION && decoded.permission.kind == 0);

    // Vouchers have their own inner signed format; no invitation or reply permission is appended.
    message = example(INBOX_VOUCHER);
    uint8_t voucher_wire[INBOX_VOUCHER_SIZE], voucher_expected[287] = {0, 3};
    assert(marshal_voucher(voucher_expected + 2, &message.voucher) == VOUCHER_SIZE);
    assert(marshal_inbox_message(voucher_wire, &message) == sizeof(voucher_wire));
    assert(memcmp(voucher_wire, voucher_expected, sizeof(voucher_wire)) == 0);
    assert(parse_inbox_message(&decoded, voucher_wire, sizeof(voucher_wire)) ==
        (int)sizeof(voucher_wire));
    memset(voucher_wire, 0, sizeof(voucher_wire));
    assert(decoded.kind == INBOX_VOUCHER);
    assert(marshal_inbox_message(voucher_wire, &decoded) == sizeof(voucher_wire));
    assert(memcmp(voucher_wire, voucher_expected, sizeof(voucher_wire)) == 0);
}

static void concatenated_records(void) {
    uint8_t wire[2 * INBOX_INVITATION_SIZE + INBOX_REPLY_SIZE + INBOX_VOUCHER_SIZE];
    const InboxKind kinds[] = {
        INBOX_FEED_INVITATION, INBOX_VOUCHER, INBOX_FEED_REPLY, INBOX_FEED_INVITATION,
    };
    const size_t sizes[] = {
        INBOX_INVITATION_SIZE, INBOX_VOUCHER_SIZE, INBOX_REPLY_SIZE, INBOX_INVITATION_SIZE,
    };
    size_t written = 0;
    for (size_t i = 0; i < 4; i++) {
        InboxMessage message = example(kinds[i]);
        message.invitation.nonce.b[0] = (uint8_t)i;
        written += marshal_inbox_message(wire + written, &message);
    }
    assert(written == sizeof(wire));

    size_t cursor = 0;
    for (size_t i = 0; i < 4; i++) {
        InboxMessage message;
        int consumed = parse_inbox_message(&message, wire + cursor, sizeof(wire) - cursor);
        assert(consumed == (int)sizes[i] && message.kind == kinds[i]);
        if (message.kind == INBOX_VOUCHER) {
            assert(message.voucher.package_size == UINT64_C(0x0102030405060708));
        } else {
            assert(message.invitation.nonce.b[0] == i);
        }
        cursor += (size_t)consumed;
    }
    assert(cursor == written);
}

static void partial_and_invalid_records(void) {
    uint8_t wire[INBOX_REPLY_SIZE];
    for (int kind = INBOX_FEED_INVITATION; kind <= INBOX_VOUCHER; kind++) {
        InboxMessage message = example((InboxKind)kind);
        size_t size = marshal_inbox_message(wire, &message);
        InboxMessage output;
        memset(&output, 0xa5, sizeof(output));
        InboxMessage before = output;
        for (size_t available = 0; available < size; available++) {
            assert(parse_inbox_message(&output, wire, available) == 0);
            assert(memcmp(&output, &before, sizeof(output)) == 0);
        }

        // Wrong inner version/kind is invalid, while incomplete input is only MORE.
        const size_t invalid_offsets[] = {2, 3, 4, 5};
        for (size_t i = 0; i < 4; i++) {
            wire[invalid_offsets[i]] ^= 1;
            assert(parse_inbox_message(&output, wire, size) == -1);
            assert(memcmp(&output, &before, sizeof(output)) == 0);
            wire[invalid_offsets[i]] ^= 1;
        }
    }

    InboxMessage message = example(INBOX_FEED_REPLY), output;
    assert(marshal_inbox_message(wire, &message) == sizeof(wire));
    memset(&output, 0xa5, sizeof(output));
    InboxMessage before = output;
    wire[INBOX_INVITATION_SIZE + 65] = PERMISSION_CONTACT;
    assert(parse_inbox_message(&output, wire, sizeof(wire)) == -1);
    assert(memcmp(&output, &before, sizeof(output)) == 0);
    wire[INBOX_INVITATION_SIZE + 64] = 1; // Unknown permission kind also invalidates the whole reply.
    assert(parse_inbox_message(&output, wire, sizeof(wire)) == -1);
    assert(memcmp(&output, &before, sizeof(output)) == 0);

    const uint16_t invalid[] = {0, 4, 256, UINT16_MAX};
    for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); i++) {
        wire[0] = (uint8_t)(invalid[i] >> 8);
        wire[1] = (uint8_t)invalid[i];
        assert(parse_inbox_message(&output, wire, sizeof(wire)) == -1);
        assert(memcmp(&output, &before, sizeof(output)) == 0);
    }
    assert(parse_inbox_message(&output, NULL, 0) == 0);
    assert(parse_inbox_message(&output, NULL, 2) == -1);
    assert(parse_inbox_message(NULL, wire, sizeof(wire)) == -1);
}

static void rejected_writes(void) {
    uint8_t wire[INBOX_REPLY_SIZE], before[INBOX_REPLY_SIZE];
    memset(wire, 0xa5, sizeof(wire));
    memcpy(before, wire, sizeof(wire));
    InboxMessage message = example((InboxKind)4);
    assert(marshal_inbox_message(wire, &message) == 0);
    assert(memcmp(wire, before, sizeof(wire)) == 0);
    message.kind = (InboxKind)0;
    assert(marshal_inbox_message(wire, &message) == 0);
    assert(memcmp(wire, before, sizeof(wire)) == 0);
    message.kind = INBOX_FEED_REPLY;
    message.permission.kind = PERMISSION_CONTACT;
    assert(marshal_inbox_message(wire, &message) == 0);
    assert(memcmp(wire, before, sizeof(wire)) == 0);
    assert(marshal_inbox_message(wire, NULL) == 0);
    assert(marshal_inbox_message(NULL, &message) == 0);
}

int main(void) {
    exact_format();
    concatenated_records();
    partial_and_invalid_records();
    rejected_writes();
    return 0;
}
