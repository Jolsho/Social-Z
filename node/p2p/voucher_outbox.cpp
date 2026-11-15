/*
 * Copyright (c) 2026 Jolsho
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "manager.h"
#include "sz_common/crypto.h"
#include <algorithm>
#include <ctime>
#include <span>

static constexpr size_t OUTBOX_PEER_LIMIT = 4;
static constexpr size_t DEFAULT_OFFERS_PER_TURN = 8;
static constexpr ConnID OUTBOX_PULL_ID = FS_OUTBOX_PAGE_CAP + 1;
static constexpr auto OUTBOX_SCAN_INTERVAL = std::chrono::seconds(1);
static constexpr auto OFFER_REPLY_TIMEOUT = std::chrono::seconds(10);
static constexpr uint64_t OFFER_RETRY_DELAY = 30;

ConnID P2P::send_outbox_offer(OutboxOffer& offer) {
    ConnID id = 0;
    if (key_is_zero(&offer.peer) || connect(offer.peer, &id) || !id) {
        return 0;
    }

    Connection& conn = connections_[id];
    auto slot = std::find_if(conn.requests_.begin(), conn.requests_.end(),
                             [](const PeerRequest& request) { return !request.offer; });
    if (slot == conn.requests_.end() || !conn.next_request_) {
        return 0;
    }
    auto index = static_cast<PeerRequestID>(slot - conn.requests_.begin());
    PeerRequestID request_id = conn.next_request_ + 2 * index + conn.outbound_;

    const auto& packet = offer.entry.packet;
    Vec* body = grab_buff(buffers_, sizeof(packet));
    if (!body) {
        return 0;
    }
    vec_write(body, packet, sizeof(packet));
    Msg msg{.too = ACTOR_P2P, .from = ACTOR_P2P, .code = PEER_VOUCHER_OFFER, .data = body};
    if (!queue_peer_packet(id, msg, request_id)) {
        put_buff(buffers_, body);
        return 0;
    }
    *slot = {request_id, &offer};
    conn.next_request_ += PEER_REQUEST_GENERATION;
    offer.request_id = request_id;
    return id;
}

bool P2P::request_outbox(ConnID id, int code, const void* data, size_t size) {
    if (!msg_has_room(free_out_msgs_, PRIORITY_WORK)) {
        return false;
    }
    Vec* body = grab_buff(buffers_, size);
    if (!body) {
        return false;
    }
    vec_write(body, data, size);
    *consume_msg(free_out_msgs_) = Msg{
        .too = ACTOR_FS, .from = ACTOR_P2P, .reliable = true, .id = id,
        .code = code, .priority = PRIORITY_WORK, .data = body,
    };
    return true;
}

void P2P::poll_outbox(std::chrono::steady_clock::time_point now) {
    if (outbox_.pulling) {
        return;
    }

    auto offers = std::span(outbox_.offers).first(outbox_.count);
    size_t in_flight = 0;
    for (auto& offer : offers) {
        if (offer.phase == OutboxPhase::AwaitingReply && offer.deadline <= now) {
            // Replies to this attempt can still arrive on the live socket.
            connections_[offer.conn].requests_[peer_request_index(offer.request_id)] = {};
            offer.phase = OutboxPhase::Retry;
        }
        in_flight += offer.phase == OutboxPhase::AwaitingReply;
    }

    bool page_done = true;
    for (auto& offer : offers) {
        page_done &= offer.phase == OutboxPhase::Done;
        if (offer.phase == OutboxPhase::Queued && in_flight < OUTBOX_PEER_LIMIT) {
            bool peer_busy = std::any_of(offers.begin(), offers.end(), [&](const OutboxOffer& other) {
                return other.phase == OutboxPhase::AwaitingReply && other.peer == offer.peer;
            });
            if (!peer_busy) {
                offer.conn = send_outbox_offer(offer);
                if (offer.conn) {
                    offer.phase = OutboxPhase::AwaitingReply;
                    offer.deadline = now + OFFER_REPLY_TIMEOUT;
                    ++in_flight;
                } else {
                    offer.phase = OutboxPhase::Retry;
                }
            }
        }

        if (offer.phase == OutboxPhase::Remove || offer.phase == OutboxPhase::Retry) {
            FSOutboxUpdate update{.id = offer.entry.id};
            if (offer.phase == OutboxPhase::Retry) {
                time_t utc = time(nullptr);
                if (utc < 0) {
                    continue;
                }
                update.retry_at = static_cast<uint64_t>(utc) + OFFER_RETRY_DELAY;
            }

            // The update ID is the page slot plus one. Keep the page until FS replies.
            auto id = static_cast<ConnID>(&offer - offers.data() + 1);
            if (request_outbox(id, FS_OUTBOX_UPDATE, &update, sizeof(update))) {
                offer.phase = OutboxPhase::Updating;
            }
        }
    }

    if (!page_done || now < outbox_.next_pull) {
        return;
    }

    bool next_owner = !outbox_.more || outbox_.remaining == 0;
    size_t budget = outbox_.remaining;
    if (next_owner) {
        budget = conf_.offers_per_turn ? conf_.offers_per_turn : DEFAULT_OFFERS_PER_TURN;
    }
    FSOutboxPull pull{
        .after = outbox_.cursor,
        .limit = static_cast<uint8_t>(std::min<size_t>(budget, FS_OUTBOX_PAGE_CAP)),
        .next_owner = next_owner,
    };
    if (request_outbox(OUTBOX_PULL_ID, FS_OUTBOX_PULL, &pull, sizeof(pull))) {
        outbox_.remaining = budget;
        outbox_.pulling = true;
    }
}

void P2P::handle_outbox_reply(Msg& msg) {
    if (msg.id == OUTBOX_PULL_ID && outbox_.pulling) {
        outbox_.pulling = false;
        outbox_.count = 0;
        outbox_.more = false;
        outbox_.next_pull = std::chrono::steady_clock::now() + OUTBOX_SCAN_INTERVAL;

        FSOutboxPage page;
        if (msg.code == FS_OUTBOX_REPLY && msg.data && msg.data->len >= sizeof(page)) {
            memcpy(&page, msg.data->b, sizeof(page));
            size_t bytes = page.count * sizeof(FSOutboxEntry);
            if (page.count <= outbox_.offers.size() && page.count <= outbox_.remaining &&
                msg.data->len == sizeof(page) + bytes) {
                const uint8_t* entry = msg.data->b + sizeof(page);
                for (auto& offer : std::span(outbox_.offers).first(page.count)) {
                    offer = {};
                    memcpy(&offer.entry, entry, sizeof(offer.entry));
                    entry += sizeof(offer.entry);

                    VoucherSubmission submission;
                    if (parse_voucher_submission(&submission, offer.entry.packet,
                                                 sizeof(offer.entry.packet)) > 0) {
                        auto route = account_peers_.find(submission.voucher.recipient);
                        if (route != account_peers_.end()) {
                            offer.peer = route->second;
                        }
                    }
                }
                outbox_.cursor = page.next;
                outbox_.count = page.count;
                outbox_.remaining -= page.count;
                outbox_.more = page.more;
                if (!key_is_zero(&page.next.owner)) {
                    outbox_.next_pull = {};
                }
            }
        }
    } else if (msg.id && msg.id <= outbox_.count) {
        auto& offer = outbox_.offers[msg.id - 1];
        if (offer.phase == OutboxPhase::Updating) {
            // On storage failure the entry remains eligible for a later scan.
            offer.phase = OutboxPhase::Done;
        }
    }

    if (msg.data) {
        return_peer_packet(msg, msg.code);
        msg.data = nullptr;
    }
}
