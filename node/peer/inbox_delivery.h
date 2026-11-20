/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#pragma once
#include "requests.h"
#include "sz_common/requests/inbox.h"

namespace peer {

struct InboxDelivery {
    RequestResult result = RequestResult::Pending;
    InboxDeliveryStatus status = INBOX_DELIVERY_RETRY;
};

extern const Handler send_inbox_delivery_handler;
extern const Handler receive_inbox_delivery_handler;

// The caller keeps the result alive until the request ends.
PeerRequestID send_inbox_delivery(Networker& net, ConnID id, const InboxRecord& record,
                                  InboxDelivery& delivery, Clock::time_point deadline);
PeerRequestID start_inbox_delivery(Networker& net, ConnID id, const uint8_t* bytes, size_t size,
                                   InboxDelivery& delivery, Clock::time_point deadline);

}
