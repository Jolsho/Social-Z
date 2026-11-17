/*
 * Copyright (c) 2026 Jolsho
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#pragma once
#include "requests.h"
#include "sz_common/requests/voucher_batch.h"

namespace peer {

struct VoucherOffer {
    HashT hash{};
    RequestResult result = RequestResult::Pending;
    VoucherOfferStatus status = VOUCHER_OFFER_RETRY;
};

extern const Handler send_voucher_handler;
extern const Handler receive_voucher_handler;

// The caller keeps result storage alive until the request ends.
PeerRequestID offer_voucher(Networker& net, ConnID id, const VoucherSubmission& offer,
                            VoucherOffer& context, Clock::time_point deadline);

PeerRequestID start_voucher_offer(Networker& net, ConnID id, const uint8_t* packet,
                                  const HashT& hash, VoucherOffer& context,
                                  Clock::time_point deadline);

}
