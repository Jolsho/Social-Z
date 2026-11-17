/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "networker.h"
#include "sockets.h"
#include "sz_common/crypto.h"
#include "sz_node/peer.h"
#include "sz_node/utils/shutdown.h"
#include <cstring>
#include <memory>

static void* poll_peer(void* context) {
    std::unique_ptr<peer::Networker> net(static_cast<peer::Networker*>(context));
    while (!should_shutdown()) {
        if (!peer::poll_once(*net, 100)) {
            sz_shutdown();
            break;
        }
    }
    return nullptr;
}

ActorThread* start_peer(Actor* actor, const PeerConfig* config, uint16_t* bound_port) {
    if (!actor || actor->id_ != ACTOR_P2P || !config || !config->identity ||
        key_is_zero(&config->identity->pub) || (config->peer_count && !config->peers) ||
        (config->account_route_count && !config->account_routes) ||
        config->redemptions_per_batch > FS_REDEMPTION_PAGE_CAP) {
        return nullptr;
    }

    try {
        auto net = std::make_unique<peer::Networker>(*actor, *config->identity);
        if (!net->buffers_ || !net->events_ || !net->incoming_ || !net->outgoing_) {
            return nullptr;
        }
        for (size_t i = 0; i < config->peer_count; ++i) {
            const auto& address = config->peers[i];
            if (key_is_zero(&address.key) || peer::trusted_peer(*net, address.key)) {
                return nullptr;
            }
            if (!address.port) {
                peer::trust_peer(*net, address.key);
            } else if (!memchr(address.ip, 0, sizeof(address.ip)) ||
                       !peer::set_peer_address(*net, address.key, address.ip, address.port)) {
                return nullptr;
            }
        }
        for (size_t i = 0; i < config->account_route_count; ++i) {
            const auto& route = config->account_routes[i];
            if (key_is_zero(&route.account) || key_is_zero(&route.peer) ||
                peer::account_peer(*net, route.account)) {
                return nullptr;
            }
            peer::bind_account(*net, route.account, route.peer);
        }
        if (config->deliver_vouchers) {
            peer::enable_outbox(*net, config->offers_per_turn);
            peer::enable_redemptions(*net, config->redemptions_per_batch);
        }

        uint16_t port = config->port;
        if (!peer::listen_peer(*net, config->bind_ip, port)) {
            return nullptr;
        }
        auto thread = std::make_unique<ActorThread>();
        if (pthread_create(&thread->t, nullptr, poll_peer, net.get()) != 0) {
            return nullptr;
        }
        net.release();
        if (bound_port) {
            *bound_port = port;
        }
        return thread.release();
    } catch (const std::exception&) {
        return nullptr;
    }
}
