/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "redemptions.h"
#include "networker.h"
#include "sockets.h"
#include "storage.h"
#include "sz_common/hash.h"
#include <algorithm>
#include <ctime>
#include <span>

namespace peer {

static constexpr uint16_t DEFAULT_REDEMPTION_LIMIT = 4;
static constexpr auto REDEMPTION_SCAN_INTERVAL = std::chrono::seconds(1);
static constexpr uint64_t REDEMPTION_RETRY_DELAY = 30;

void enable_redemptions(Networker& net, uint16_t limit) {
    net.redemptions_.limit = std::min<uint16_t>(limit ? limit : DEFAULT_REDEMPTION_LIMIT,
                                               FS_REDEMPTION_PAGE_CAP);
}

void poll_redemptions(Networker& net, Clock::time_point now) {
    Redemptions& queue = net.redemptions_;
    if (queue.pulling) {
        return;
    }
    time_t utc = time(nullptr);
    if (utc < 0) {
        return;
    }
    const auto seconds = static_cast<uint64_t>(utc);
    auto jobs = std::span(queue.jobs).first(queue.count);
    for (auto& job : jobs) {
        bool expired = job.entry.expires_at <= seconds;
        if ((job.phase == RedemptionPhase::Queued || job.phase == RedemptionPhase::Connecting) && expired) {
            job.phase = RedemptionPhase::Update;
        }
        if (job.phase == RedemptionPhase::Queued) {
            // One fetch per destination in this batch. A later job can reuse its saved file.
            bool busy = std::any_of(jobs.begin(), jobs.end(), [&](const RedemptionJob& other) {
                return (other.phase == RedemptionPhase::Connecting || other.phase == RedemptionPhase::Receiving) &&
                       other.entry.id.recipient == job.entry.id.recipient &&
                       hash_is_equal(&other.entry.package_label, &job.entry.package_label);
            });
            if (busy) {
                continue;
            }
            job.connection = connect_peer(net, job.entry.source_peer);
            job.phase = job.connection ? RedemptionPhase::Connecting : RedemptionPhase::Update;
        }
        if (job.phase == RedemptionPhase::Connecting) {
            const Connection& conn = net.connections_[job.connection];
            if (conn.fd < 0 || conn.remote != job.entry.source_peer) {
                job.phase = RedemptionPhase::Update;
            } else if (conn.ready) {
                bool started = redeem_voucher(net, job.connection, job.entry.id, job.result,
                                               Clock::time_point::max()) != 0;
                job.phase = started ? RedemptionPhase::Receiving : RedemptionPhase::Update;
            }
        }
        if (job.phase == RedemptionPhase::Receiving && job.result != VoucherRedemption::Pending) {
            // FS moves a successful job to ready itself.
            job.phase = job.result == VoucherRedemption::Stored ? RedemptionPhase::Done
                                                                : RedemptionPhase::Update;
        }
        if (job.phase == RedemptionPhase::Update) {
            FSRedemptionUpdate update{.id = job.entry.id};
            // Vouchers are issued after upload. A confirmed miss at the source ends redemption.
            if (!expired && job.result != VoucherRedemption::Denied &&
                job.result != VoucherRedemption::Missing) {
                update.retry_at = seconds + REDEMPTION_RETRY_DELAY;
            }
            auto id = static_cast<ConnID>(REDEMPTION_PULL_ID + 1 + (&job - jobs.data()));
            if (queue_storage(net, id, FS_REDEMPTION_UPDATE, &update, sizeof(update))) {
                job.phase = RedemptionPhase::Updating;
            }
        }
    }

    if (now < queue.next_pull || std::any_of(jobs.begin(), jobs.end(), [](const RedemptionJob& job) {
            return job.phase != RedemptionPhase::Done;
        })) {
        return;
    }
    FSRedemptionPull pull{.after = queue.cursor, .limit = static_cast<uint8_t>(queue.limit)};
    if (queue_storage(net, REDEMPTION_PULL_ID, FS_REDEMPTION_PULL, &pull, sizeof(pull))) {
        queue.pulling = true;
    }
}

void receive_redemptions(Networker& net, const Msg& msg) {
    Redemptions& queue = net.redemptions_;
    if (msg.id != REDEMPTION_PULL_ID) {
        size_t index = msg.id > REDEMPTION_PULL_ID ? msg.id - REDEMPTION_PULL_ID - 1 : queue.count;
        if (index < queue.count && queue.jobs[index].phase == RedemptionPhase::Updating) {
            queue.jobs[index].phase = RedemptionPhase::Done;
        }
        return;
    }
    if (!queue.pulling) {
        return;
    }

    queue.pulling = false;
    queue.count = 0;
    queue.next_pull = Clock::now() + REDEMPTION_SCAN_INTERVAL;
    FSRedemptionPage page;
    if (msg.code != FS_REDEMPTION_PAGE || !msg.data || msg.data->len < sizeof(page)) {
        return;
    }
    memcpy(&page, msg.data->b, sizeof(page));
    if (page.count > queue.jobs.size() ||
        msg.data->len != sizeof(page) + page.count * sizeof(FSRedemptionEntry)) {
        return;
    }

    auto* bytes = msg.data->b + sizeof(page);
    for (auto& job : std::span(queue.jobs).first(page.count)) {
        job = {};
        memcpy(&job.entry, bytes, sizeof(job.entry));
        bytes += sizeof(job.entry);
    }
    queue.count = page.count;
    queue.cursor = page.more ? page.next : FSVoucherID{};
    if (page.more) {
        queue.next_pull = {};
    }
}

}
