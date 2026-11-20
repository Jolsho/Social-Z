/*
 * Copyright (c) 2026 Jolsho
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "outbox.h"
#include "networker.h"
#include "sockets.h"
#include "storage.h"
#include "sz_common/crypto.h"
#include <algorithm>
#include <ctime>
#include <span>

namespace peer {

constexpr size_t OUTBOX_PEER_LIMIT = 4;
constexpr auto OUTBOX_SCAN_INTERVAL = std::chrono::seconds(1);
constexpr auto OFFER_REPLY_TIMEOUT = std::chrono::seconds(10);
constexpr uint64_t OFFER_RETRY_DELAY = 30;

void enable_outbox(Networker& net, uint16_t offers_per_turn) {
    net.outbox_.offers_per_turn = offers_per_turn ? offers_per_turn : 8;
}

void poll_outbox(Networker& net, Clock::time_point now) {
    Outbox& outbox = net.outbox_;
    if (outbox.pulling) {
        return;
    }

    auto page = std::span(outbox.page).first(outbox.count);
    time_t utc = page.empty() ? 0 : time(nullptr);
    size_t in_flight = 0;
    for (auto& offer : page) {
        bool inbox = offer.entry.packet_size != VOUCHER_SUBMISSION_SIZE;
        bool pending = offer.phase == OutboxPhase::Queued || offer.phase == OutboxPhase::Connecting;
        if (inbox && pending && utc >= 0 && offer.inbox_expires_at <= static_cast<uint64_t>(utc)) {
            offer.inbox_reply = {RequestResult::Complete, INBOX_DELIVERY_DENIED};
            offer.phase = OutboxPhase::Update;
        } else if (offer.phase == OutboxPhase::Connecting) {
            const Connection& conn = net.connections_[offer.connection];
            if (conn.fd < 0 || memcmp(conn.remote.b, offer.peer.b, KEY_SIZE) != 0) {
                offer.phase = OutboxPhase::Update;
            }
        } else if (offer.phase == OutboxPhase::Sending &&
                   (inbox ? offer.inbox_reply.result : offer.reply.result) != RequestResult::Pending) {
            offer.phase = OutboxPhase::Update;
        }
        in_flight += offer.phase == OutboxPhase::Connecting || offer.phase == OutboxPhase::Sending;
    }

    bool page_done = true;
    for (auto& offer : page) {
        bool inbox = offer.entry.packet_size != VOUCHER_SUBMISSION_SIZE;
        page_done &= offer.phase == OutboxPhase::Done;
        if (offer.phase == OutboxPhase::Queued && in_flight < OUTBOX_PEER_LIMIT) {
            bool peer_busy = std::any_of(page.begin(), page.end(), [&](const OutboxOffer& other) {
                return (other.phase == OutboxPhase::Connecting ||
                        other.phase == OutboxPhase::Sending) &&
                    memcmp(other.peer.b, offer.peer.b, KEY_SIZE) == 0;
            });
            if (!peer_busy) {
                offer.connection = connect_peer(net, offer.peer);
                if (offer.connection) {
                    offer.phase = OutboxPhase::Connecting;
                    ++in_flight;
                } else {
                    offer.phase = OutboxPhase::Update;
                }
            }
        }

        // Connection setup occupies a peer slot. The offer timeout starts after the handshake.
        if (offer.phase == OutboxPhase::Connecting && ready(net, offer.connection)) {
            auto deadline = now + OFFER_REPLY_TIMEOUT;
            auto started = inbox
                ? start_inbox_delivery(net, offer.connection, offer.entry.packet, offer.entry.packet_size,
                                       offer.inbox_reply, deadline)
                : start_voucher_offer(net, offer.connection, offer.entry.packet,
                                      offer.entry.id.packet_hash, offer.reply, deadline);
            if (started) {
                offer.phase = OutboxPhase::Sending;
            } else {
                offer.phase = OutboxPhase::Update;
                --in_flight;
            }
        }

        if (offer.phase == OutboxPhase::Update) {
            FSOutboxUpdate update{.id = offer.entry.id};
            bool retry = inbox
                ? offer.inbox_reply.result != RequestResult::Complete ||
                    offer.inbox_reply.status == INBOX_DELIVERY_FULL ||
                    offer.inbox_reply.status == INBOX_DELIVERY_RETRY
                : offer.reply.result != RequestResult::Complete || offer.reply.status == VOUCHER_OFFER_RETRY;
            if (retry) {
                if (utc < 0) {
                    continue;
                }
                update.retry_at = static_cast<uint64_t>(utc) + OFFER_RETRY_DELAY;
                if (inbox) {
                    update.retry_at = std::min(update.retry_at, offer.inbox_expires_at);
                }
            }

            // Outbox IDs follow the connection slots. Retain the page until FS commits the updates.
            auto id = static_cast<ConnID>(OUTBOX_PULL_ID + 1 + (&offer - page.data()));
            if (queue_storage(net, id, FS_OUTBOX_UPDATE, &update, sizeof(update))) {
                offer.phase = OutboxPhase::Updating;
            }
        }
    }

    if (!page_done || now < outbox.next_pull) {
        return;
    }

    bool next_owner = !outbox.more || outbox.remaining == 0;
    size_t budget = next_owner ? outbox.offers_per_turn : outbox.remaining;
    FSOutboxPull pull{
        .after = outbox.cursor,
        .limit = static_cast<uint8_t>(std::min<size_t>(budget, FS_OUTBOX_PAGE_CAP)),
        .next_owner = next_owner,
        .include_inbox = true,
    };
    if (queue_storage(net, OUTBOX_PULL_ID, FS_OUTBOX_PULL, &pull, sizeof(pull))) {
        outbox.remaining = budget;
        outbox.pulling = true;
    }
}

void receive_outbox(Networker& net, const Msg& msg) {
    Outbox& outbox = net.outbox_;
    if (msg.id != OUTBOX_PULL_ID) {
        size_t index = msg.id > OUTBOX_PULL_ID ? msg.id - OUTBOX_PULL_ID - 1 : outbox.count;
        if (index < outbox.count && outbox.page[index].phase == OutboxPhase::Updating) {
            // A failed update will leave the entry eligible on the next scan.
            outbox.page[index].phase = OutboxPhase::Done;
        }
        return;
    }
    if (!outbox.pulling) {
        return;
    }

    outbox.pulling = false;
    outbox.count = 0;
    outbox.more = false;
    outbox.next_pull = Clock::now() + OUTBOX_SCAN_INTERVAL;

    FSOutboxPage page;
    if (msg.code != FS_OUTBOX_REPLY || !msg.data || msg.data->len < sizeof(page)) {
        return;
    }
    memcpy(&page, msg.data->b, sizeof(page));
    if (page.count > outbox.page.size() || page.count > outbox.remaining ||
        msg.data->len != sizeof(page) + page.count * sizeof(FSOutboxEntry)) {
        return;
    }

    const uint8_t* entry = msg.data->b + sizeof(page);
    for (auto& offer : std::span(outbox.page).first(page.count)) {
        offer = {};
        memcpy(&offer.entry, entry, sizeof(offer.entry));
        entry += sizeof(offer.entry);

        const auto& packet = offer.entry;
        const Key* peer = nullptr;
        if (packet.packet_size == VOUCHER_SUBMISSION_SIZE) {
            VoucherSubmission voucher;
            if (parse_voucher_submission(&voucher, packet.packet, packet.packet_size) > 0) {
                peer = account_peer(net, voucher.voucher.recipient);
            }
        } else if (packet.packet_size == INBOX_INVITATION_SIZE || packet.packet_size == INBOX_REPLY_SIZE) {
            InboxRecord record;
            if (parse_inbox_record(&record, packet.packet, packet.packet_size) == packet.packet_size) {
                offer.inbox_expires_at = record.invitation.expires_at;
                peer = account_peer(net, record.contact_permission.giver);
            }
        }
        if (peer) {
            offer.peer = *peer;
        }
    }
    outbox.cursor = page.next;
    outbox.count = page.count;
    outbox.remaining -= page.count;
    outbox.more = page.more;
    if (!key_is_zero(&page.next.owner)) {
        outbox.next_pull = {};
    }
}

}
