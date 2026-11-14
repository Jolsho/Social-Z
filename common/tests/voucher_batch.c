/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "sz_common/requests/requests.h"
#include "sz_common/crypto.h"
#include "sz_common/hash.h"
#include <assert.h>

static VoucherSubmission make_submission(const Key* sender, uint8_t recipient) {
    VoucherSubmission submission = {0};
    submission.contact.kind = PERMISSION_CONTACT;
    memset(submission.contact.giver.b, recipient, KEY_SIZE);
    submission.contact.recipient = *sender;
    memset(submission.contact.nonce.b, 0x33, NONCE_SIZE);
    memset(submission.contact.signature.b, 0x44, SIGNATURE_SIZE);

    submission.feed = submission.contact;
    submission.feed.kind = PERMISSION_FEED;
    submission.feed.contact_hash = hash_perm(&submission.contact);
    memset(submission.feed.data, 0x66, PERM_DATA_SIZE);
    memset(submission.feed.signature.b, 0x77, SIGNATURE_SIZE);

    submission.voucher.sender = *sender;
    submission.voucher.recipient = submission.contact.giver;
    submission.voucher.permission_hash = hash_perm(&submission.feed);
    submission.voucher.package_size = UINT64_C(0x0102030405060708);
    submission.voucher.expires_at = UINT64_C(0x1112131415161718);
    memset(submission.voucher.package_hash.b, 0x88, HASH_SIZE);
    memset(submission.voucher.encrypted_key, 0x99, VOUCHER_KEY_SIZE);
    memset(submission.voucher.signature.b, 0xaa, SIGNATURE_SIZE);
    return submission;
}

static size_t write_batch(uint8_t* bytes, uint32_t count, const KeyPair* owner) {
    Request request = {
        .kind = REQUEST_QUEUE_VOUCHERS,
        .data.voucher_batch = {.owner = owner->pub, .count = count},
    };
    size_t cursor = marshal_voucher_batch_request(bytes, &request);
    assert(cursor == VOUCHER_BATCH_HEADER_SIZE);
    for (uint32_t i = 0; i < count; i++) {
        VoucherSubmission submission = make_submission(&owner->pub, (uint8_t)(i + 1));
        assert(marshal_voucher_submission(bytes + cursor, &submission) == VOUCHER_SUBMISSION_SIZE);
        cursor += VOUCHER_SUBMISSION_SIZE;
    }
    cursor += SIGNATURE_SIZE;
    assert(sign_voucher_batch_request(bytes, cursor, &owner->priv) == 0);
    return cursor;
}

static void headers_and_count_limits(void) {
    _Static_assert(VOUCHER_BATCH_HEADER_SIZE == 40, "Batch header size");
    _Static_assert(VOUCHER_SUBMISSION_SIZE == 732, "Submission size");
    _Static_assert(VOUCHER_BATCH_MAX_SIZE == 46952, "Maximum signed batch size");
    Request request = {.kind = REQUEST_QUEUE_VOUCHERS};
    memset(request.data.voucher_batch.owner.b, 0x22, KEY_SIZE);
    uint8_t bytes[VOUCHER_BATCH_HEADER_SIZE + 1];
    const uint32_t counts[] = {1, VOUCHER_BATCH_MAX_COUNT};
    for (size_t i = 0; i < sizeof(counts) / sizeof(counts[0]); i++) {
        request.data.voucher_batch.count = counts[i];
        memset(bytes, 0xcc, sizeof(bytes));
        assert(marshal_voucher_batch_request(bytes, &request) == VOUCHER_BATCH_HEADER_SIZE);
        const uint8_t prefix[] = {0, 1, 0, REQUEST_QUEUE_VOUCHERS};
        assert(memcmp(bytes, prefix, sizeof(prefix)) == 0);
        assert(memcmp(bytes + 4, request.data.voucher_batch.owner.b, KEY_SIZE) == 0);
        assert(bytes[36] == 0 && bytes[37] == 0 && bytes[38] == 0 && bytes[39] == counts[i]);
        assert(bytes[40] == 0xcc);
        Request parsed = {0};
        assert(parse_request(&parsed, bytes, VOUCHER_BATCH_HEADER_SIZE) == 0);
        assert(parsed.kind == REQUEST_QUEUE_VOUCHERS);
        assert(parsed.data.voucher_batch.count == counts[i]);
        assert(memcmp(parsed.data.voucher_batch.owner.b, bytes + 4, KEY_SIZE) == 0);
    }

    Request output;
    memset(&output, 0xaa, sizeof(output));
    uint8_t before[sizeof(output)];
    memcpy(before, &output, sizeof(output));
    for (size_t size = 0; size < VOUCHER_BATCH_HEADER_SIZE; size++) {
        assert(parse_request(&output, bytes, size) == -1);
        assert(memcmp(&output, before, sizeof(output)) == 0);
    }
    assert(parse_request(&output, bytes, sizeof(bytes)) == -1);
    const size_t invalid_fields[] = {0, 1, 2, 3, 36, 37, 38, 39};
    for (size_t i = 0; i < sizeof(invalid_fields) / sizeof(invalid_fields[0]); i++) {
        bytes[invalid_fields[i]] ^= 0x80;
        assert(parse_request(&output, bytes, VOUCHER_BATCH_HEADER_SIZE) == -1);
        assert(memcmp(&output, before, sizeof(output)) == 0);
        bytes[invalid_fields[i]] ^= 0x80;
    }

    const uint32_t invalid_counts[] = {0, VOUCHER_BATCH_MAX_COUNT + 1, UINT32_MAX};
    for (size_t i = 0; i < sizeof(invalid_counts) / sizeof(invalid_counts[0]); i++) {
        request.data.voucher_batch.count = invalid_counts[i];
        memset(bytes, 0xcc, sizeof(bytes));
        assert(marshal_voucher_batch_request(bytes, &request) == 0);
        for (size_t j = 0; j < sizeof(bytes); j++) {
            assert(bytes[j] == 0xcc);
        }
        for (size_t j = 0; j < 4; j++) {
            bytes[39 - j] = (uint8_t)(invalid_counts[i] >> (8 * j));
        }
        bytes[0] = bytes[2] = 0;
        bytes[1] = 1;
        bytes[3] = REQUEST_QUEUE_VOUCHERS;
        assert(parse_request(&output, bytes, VOUCHER_BATCH_HEADER_SIZE) == -1);
        assert(memcmp(&output, before, sizeof(output)) == 0);
    }
    request.kind = REQUEST_PUBLISH_VOUCHERS;
    request.data.voucher_batch.count = 1;
    assert(marshal_voucher_batch_request(bytes, &request) == 0);
}

static void packed_submissions_and_partial_input(const KeyPair* owner) {
    VoucherSubmission submission = make_submission(&owner->pub, 1);
    uint8_t bytes[VOUCHER_SUBMISSION_SIZE + 1];
    memset(bytes, 0xcc, sizeof(bytes));
    assert(marshal_voucher_submission(bytes, &submission) == VOUCHER_SUBMISSION_SIZE);
    assert(bytes[VOUCHER_SUBMISSION_SIZE] == 0xcc);

    // Reuse the existing canonical records unchanged, without native padding or repeated headers.
    uint8_t expected[VOUCHER_SUBMISSION_SIZE];
    assert(marshal_perm(expected, &submission.contact) == 138);
    assert(marshal_perm(expected + 138, &submission.feed) == 309);
    assert(marshal_voucher(expected + 447, &submission.voucher) == 285);
    assert(memcmp(bytes, expected, sizeof(expected)) == 0);

    VoucherSubmission output;
    memset(&output, 0xaa, sizeof(output));
    uint8_t before[sizeof(output)];
    memcpy(before, &output, sizeof(output));
    for (size_t size = 0; size < VOUCHER_SUBMISSION_SIZE; size++) {
        assert(parse_voucher_submission(&output, bytes, size) == 0);
        assert(memcmp(&output, before, sizeof(output)) == 0);
    }
    const size_t invalid_fields[] = {64, 65, 202, 203, 447, 448, 449, 450};
    for (size_t i = 0; i < sizeof(invalid_fields) / sizeof(invalid_fields[0]); i++) {
        bytes[invalid_fields[i]] ^= 1;
        assert(parse_voucher_submission(&output, bytes, sizeof(bytes)) == -1);
        assert(memcmp(&output, before, sizeof(output)) == 0);
        bytes[invalid_fields[i]] ^= 1;
    }
    bytes[65] = PERMISSION_FEED;
    assert(parse_voucher_submission(&output, bytes, sizeof(bytes)) == -1);
    bytes[65] = PERMISSION_CONTACT;
    bytes[203] = PERMISSION_CONTACT;
    assert(parse_voucher_submission(&output, bytes, sizeof(bytes)) == -1);
    assert(memcmp(&output, before, sizeof(output)) == 0);
    bytes[203] = PERMISSION_FEED;

    assert(parse_voucher_submission(&output, bytes, sizeof(bytes)) == VOUCHER_SUBMISSION_SIZE);
    memset(bytes, 0xdd, sizeof(bytes)); // No borrowed input pointers survive parsing.
    assert(marshal_voucher_submission(bytes, &output) == VOUCHER_SUBMISSION_SIZE);
    assert(memcmp(bytes, expected, sizeof(expected)) == 0);
    assert(parse_voucher_submission(NULL, bytes, sizeof(bytes)) == -1);
    assert(parse_voucher_submission(&output, NULL, sizeof(bytes)) == -1);

    memset(bytes, 0xcc, sizeof(bytes));
    submission.contact.kind = PERMISSION_FEED;
    assert(marshal_voucher_submission(bytes, &submission) == 0);
    submission.contact.kind = PERMISSION_CONTACT;
    submission.feed.kind = PERMISSION_CONTACT;
    assert(marshal_voucher_submission(bytes, &submission) == 0);
    for (size_t i = 0; i < sizeof(bytes); i++) {
        assert(bytes[i] == 0xcc);
    }
}

static void signed_batches_and_streamed_packets(const KeyPair* owner) {
    uint8_t bytes[VOUCHER_BATCH_MAX_SIZE + 1];
    const uint32_t counts[] = {1, 2, VOUCHER_BATCH_MAX_COUNT};
    for (size_t i = 0; i < sizeof(counts) / sizeof(counts[0]); i++) {
        size_t size = write_batch(bytes, counts[i], owner);
        assert(verify_voucher_batch_request_signature(bytes, size));
        Request header = {0};
        assert(parse_request(&header, bytes, VOUCHER_BATCH_HEADER_SIZE) == 0);
        assert(parse_request(&header, bytes, size) == -1); // Dispatch takes only the fixed header.

        // Simulate arbitrary write boundaries, decoding one packet whenever enough bytes arrive.
        size_t cursor = VOUCHER_BATCH_HEADER_SIZE;
        uint32_t parsed_count = 0;
        for (size_t available = cursor; available <= size; available++) {
            while (parsed_count < header.data.voucher_batch.count) {
                VoucherSubmission packet;
                int consumed = parse_voucher_submission(&packet, bytes + cursor, available - cursor);
                if (!consumed) {
                    break;
                }
                assert(consumed == VOUCHER_SUBMISSION_SIZE);
                assert(packet.voucher.recipient.b[0] == parsed_count + 1);
                cursor += consumed;
                parsed_count++;
            }
        }
        assert(parsed_count == counts[i] && cursor == size - SIGNATURE_SIZE);
    }

    size_t size = write_batch(bytes, 2, owner);
    HashT digest;
    assert(voucher_batch_signing_hash(&digest, bytes, size) == 0);
    static const uint8_t domain[] = "sz/voucher-batch";
    Hasher hasher = new_hasher();
    hash_update(&hasher, domain, sizeof(domain) - 1);
    hash_update(&hasher, bytes, size - SIGNATURE_SIZE);
    HashT expected = hash_finalize(&hasher);
    assert(hash_is_equal(&digest, &expected));

    // The outer signature authenticates every header/payload/signature byte against tampering.
    for (size_t i = 0; i < size; i++) {
        bytes[i] ^= 1;
        assert(!verify_voucher_batch_request_signature(bytes, size));
        bytes[i] ^= 1;
    }
    uint8_t saved[VOUCHER_BATCH_HEADER_SIZE + 2 * VOUCHER_SUBMISSION_SIZE + SIGNATURE_SIZE];
    memcpy(saved, bytes, size);
    for (size_t length = 0; length < size; length++) {
        assert(voucher_batch_signing_hash(&digest, bytes, length) == -1);
        assert(hash_is_equal(&digest, &expected));
        assert(sign_voucher_batch_request(bytes, length, &owner->priv) == -1);
        assert(!verify_voucher_batch_request_signature(bytes, length));
    }
    assert(!verify_voucher_batch_request_signature(bytes, size + 1));
    KeyPair other;
    assert(new_keypair(&other) == 0);
    assert(sign_voucher_batch_request(bytes, size, &other.priv) == -1);
    assert(memcmp(saved, bytes, size) == 0);

    // The sender node authenticates opaque packets; their permissions/signatures are receiver policy.
    bytes[VOUCHER_BATCH_HEADER_SIZE + 65] = 0xff;
    assert(sign_voucher_batch_request(bytes, size, &owner->priv) == 0);
    assert(verify_voucher_batch_request_signature(bytes, size));
    VoucherSubmission packet;
    assert(parse_voucher_submission(&packet, bytes + VOUCHER_BATCH_HEADER_SIZE,
                                   VOUCHER_SUBMISSION_SIZE) == -1);
    assert(sign_voucher_batch_request(bytes, size, NULL) == -1);
    assert(voucher_batch_signing_hash(NULL, bytes, size) == -1);
    assert(!verify_voucher_batch_request_signature(NULL, size));
}

static void batch_responses(void) {
    uint8_t bytes[VOUCHER_BATCH_RESPONSE_SIZE + 1];
    const VoucherBatchStatus statuses[] = {
        VOUCHER_BATCH_QUEUED, VOUCHER_BATCH_DENIED, VOUCHER_BATCH_OUTBOX_FULL,
    };
    for (size_t i = 0; i < sizeof(statuses) / sizeof(statuses[0]); i++) {
        const uint8_t expected[] = {0, 1, 0, REQUEST_QUEUE_VOUCHERS, 0, (uint8_t)statuses[i]};
        assert(marshal_voucher_batch_response(bytes, statuses[i]) == sizeof(expected));
        assert(memcmp(bytes, expected, sizeof(expected)) == 0);
        VoucherBatchStatus parsed = (VoucherBatchStatus)99;
        assert(parse_voucher_batch_response(&parsed, bytes, sizeof(expected)) == 0);
        assert(parsed == statuses[i]);
        for (size_t size = 0; size < sizeof(expected); size++) {
            assert(parse_voucher_batch_response(&parsed, bytes, size) == -1);
            assert(parsed == statuses[i]);
        }
        assert(parse_voucher_batch_response(&parsed, bytes, sizeof(bytes)) == -1);
        for (size_t field = 0; field < sizeof(expected); field++) {
            bytes[field] ^= 0x80;
            assert(parse_voucher_batch_response(&parsed, bytes, sizeof(expected)) == -1);
            assert(parsed == statuses[i]);
            bytes[field] ^= 0x80;
        }
    }
    bytes[5] = 3;
    VoucherBatchStatus parsed = VOUCHER_BATCH_QUEUED;
    assert(parse_voucher_batch_response(&parsed, bytes, VOUCHER_BATCH_RESPONSE_SIZE) == -1);
    assert(parsed == VOUCHER_BATCH_QUEUED);
    bytes[0] = 0xaa;
    assert(marshal_voucher_batch_response(bytes, (VoucherBatchStatus)3) == 0);
    assert(bytes[0] == 0xaa);
    assert(marshal_voucher_batch_response(NULL, VOUCHER_BATCH_QUEUED) == 0);
    assert(parse_voucher_batch_response(&parsed, NULL, VOUCHER_BATCH_RESPONSE_SIZE) == -1);
    assert(parse_voucher_batch_response(NULL, bytes, VOUCHER_BATCH_RESPONSE_SIZE) == -1);
}

static void offer_replies(void) {
    HashT hash = {{0x42}};
    uint8_t bytes[VOUCHER_OFFER_REPLY_SIZE + 1];
    for (int i = VOUCHER_OFFER_SAVED; i <= VOUCHER_OFFER_DENIED; ++i) {
        VoucherOfferStatus status = (VoucherOfferStatus)i;
        assert(marshal_voucher_offer_reply(bytes, status, &hash) == VOUCHER_OFFER_REPLY_SIZE);
        assert(bytes[0] == i && memcmp(bytes + 1, hash.b, HASH_SIZE) == 0);

        VoucherOfferStatus parsed;
        HashT packet_hash;
        assert(parse_voucher_offer_reply(&parsed, &packet_hash, bytes, VOUCHER_OFFER_REPLY_SIZE) == 0);
        assert(parsed == status && hash_is_equal(&packet_hash, &hash));
        assert(parse_voucher_offer_reply(&parsed, &packet_hash, bytes, sizeof(bytes)) == -1);
        assert(parse_voucher_offer_reply(&parsed, &packet_hash, bytes, sizeof(bytes) - 2) == -1);
        bytes[0] = 255;
        assert(parse_voucher_offer_reply(&parsed, &packet_hash, bytes, VOUCHER_OFFER_REPLY_SIZE) == -1);
        assert(parsed == status && hash_is_equal(&packet_hash, &hash));
    }
    assert(marshal_voucher_offer_reply(bytes, (VoucherOfferStatus)255, &hash) == 0);
}

int main(void) {
    KeyPair owner;
    assert(new_keypair(&owner) == 0);
    headers_and_count_limits();
    packed_submissions_and_partial_input(&owner);
    signed_batches_and_streamed_packets(&owner);
    batch_responses();
    offer_replies();
    return 0;
}
