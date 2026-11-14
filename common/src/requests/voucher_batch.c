/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "sz_common/requests/requests.h"
#include "sz_common/crypto.h"
#include "sz_common/hash.h"

size_t marshal_voucher_submission(
    uint8_t out[VOUCHER_SUBMISSION_SIZE], const VoucherSubmission* submission
) {
    if (submission->contact.kind != PERMISSION_CONTACT ||
        submission->feed.kind != PERMISSION_FEED) {
        return 0;
    }

    // These records have fixed canonical sizes; native struct padding stays off the wire.
    uint8_t* cursor = out;
    cursor += marshal_perm(cursor, &submission->contact);
    cursor += marshal_perm(cursor, &submission->feed);
    marshal_voucher(cursor, &submission->voucher);
    return VOUCHER_SUBMISSION_SIZE;
}

int parse_voucher_submission(VoucherSubmission* out, const uint8_t* bytes, size_t size) {
    if (!out || !bytes) {
        return -1;
    }
    if (size < VOUCHER_SUBMISSION_SIZE) {
        return 0;
    }

    // Publish only a complete decoded packet; input remains borrowed for this call alone.
    VoucherSubmission submission = {0};
    const uint8_t* cursor = bytes;
    if (unmarshal_perm(cursor, CONTACT_PERMISSION_SIZE, &submission.contact)
        != CONTACT_PERMISSION_SIZE) {
        return -1;
    }
    cursor += CONTACT_PERMISSION_SIZE;
    if (unmarshal_perm(cursor, FEED_PERMISSION_SIZE, &submission.feed)
        != FEED_PERMISSION_SIZE) {
        return -1;
    }
    cursor += FEED_PERMISSION_SIZE;
    if (unmarshal_voucher(cursor, VOUCHER_SIZE, &submission.voucher) != VOUCHER_SIZE) {
        return -1;
    }

    *out = submission;
    return VOUCHER_SUBMISSION_SIZE;
}

int voucher_batch_signing_hash(HashT* out, const uint8_t* bytes, size_t size) {
    Request request = {0};
    if (!out || !bytes || size < VOUCHER_BATCH_HEADER_SIZE + SIGNATURE_SIZE ||
        parse_request(&request, bytes, VOUCHER_BATCH_HEADER_SIZE) != 0 ||
        request.kind != REQUEST_QUEUE_VOUCHERS) {
        return -1;
    }

    size_t expected = VOUCHER_BATCH_HEADER_SIZE + SIGNATURE_SIZE
        + (size_t)request.data.voucher_batch.count * VOUCHER_SUBMISSION_SIZE;
    if (size != expected) {
        return -1;
    }

    static const uint8_t domain[] = "sz/voucher-batch";
    Hasher hasher = new_hasher();
    hash_update(&hasher, domain, sizeof(domain) - 1);
    hash_update(&hasher, bytes, size - SIGNATURE_SIZE);
    *out = hash_finalize(&hasher);
    return 0;
}

int sign_voucher_batch_request(uint8_t* bytes, size_t size, const SigningKey* key) {
    HashT hash;
    Signature signature;
    if (!key || voucher_batch_signing_hash(&hash, bytes, size) != 0 ||
        sign_hash(key, &signature, &hash) != 0) {
        return -1;
    }

    Key owner;
    memcpy(owner.b, bytes + 4, KEY_SIZE);
    if (!valid_signature(&owner, &signature, &hash)) {
        return -1;
    }

    memcpy(bytes + size - SIGNATURE_SIZE, signature.b, SIGNATURE_SIZE);
    return 0;
}

bool verify_voucher_batch_request_signature(const uint8_t* bytes, size_t size) {
    HashT hash;
    if (voucher_batch_signing_hash(&hash, bytes, size) != 0) {
        return false;
    }

    Key owner;
    Signature signature;
    memcpy(owner.b, bytes + 4, KEY_SIZE);
    memcpy(signature.b, bytes + size - SIGNATURE_SIZE, SIGNATURE_SIZE);
    return valid_signature(&owner, &signature, &hash);
}

size_t marshal_voucher_offer_reply(
    uint8_t out[VOUCHER_OFFER_REPLY_SIZE], VoucherOfferStatus status, const HashT* packet_hash
) {
    if (!out || !packet_hash || status < VOUCHER_OFFER_SAVED || status > VOUCHER_OFFER_DENIED) {
        return 0;
    }

    out[0] = (uint8_t)status;
    memcpy(out + 1, packet_hash->b, HASH_SIZE);
    return VOUCHER_OFFER_REPLY_SIZE;
}

int parse_voucher_offer_reply(
    VoucherOfferStatus* status, HashT* packet_hash, const uint8_t* bytes, size_t size
) {
    if (!status || !packet_hash || !bytes || size != VOUCHER_OFFER_REPLY_SIZE ||
        bytes[0] > VOUCHER_OFFER_DENIED) {
        return -1;
    }

    *status = (VoucherOfferStatus)bytes[0];
    memcpy(packet_hash->b, bytes + 1, HASH_SIZE);
    return 0;
}
