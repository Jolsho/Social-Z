/*
 * Copyright (c) 2026 Jolsho
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "config.h"
#include "sz_node/actor.h"
#include "sz_node/sz.h"
#include "sz_node/fs.h"
#include "sz_node/peer.h"
#include "sz_node/utils/identity.h"
#include "sz_node/utils/path.hpp"
#include <cstdio>
#include <cstring>
#include <sodium.h>

#ifdef SZ_NODE_HTTP
#include "sz_node/http.h"
#endif

int main(int argc, char** argv) {
    if (argc == 5 && std::strcmp(argv[1], "enroll") == 0) {
        return enroll_configured_account(argv[2], argv[3], argv[4]);
    }

    NodeConfig config;
    if (argc > 2) {
        std::fprintf(stderr, "Usage: socialz [CONFIG_FILE]\n"
                             "       socialz enroll CONFIG_FILE USERNAME ACCOUNT_PUBLIC_KEY_HEX\n");
        return 1;
    }
    if (argc == 2 && !load_node_config(argv[1], config)) {
        return 1;
    }

    auto identity_dir = config.data_dir.empty() ? PATHS.config_dir
                                                : std::filesystem::path(config.data_dir);
    std::error_code directory_error;
    std::filesystem::create_directories(identity_dir, directory_error);
    KeyPair identity{};
    if (directory_error || sodium_init() < 0 ||
        !load_node_identity(identity, (identity_dir / "keys").c_str())) {
        std::fprintf(stderr, "Could not load the node identity\n");
        return 1;
    }
    config.fs.peer_key = identity.pub;

    SZT* szt = new_sz();
    if (!szt) {
        sodium_memzero(&identity, sizeof(identity));
        std::fprintf(stderr, "Could not initialize the node\n");
        return 1;
    }

    if (stop_on_signal(szt) != 0) {
        std::fprintf(stderr, "Could not initialize shutdown signals\n");
        sodium_memzero(&identity, sizeof(identity));
        delete_sz(szt);
        return 1;
    }
    ActorConfig conf = default_actor_config(ACTOR_FS, 64);
    ActorThread* fs = start_fs(new_actor(szt, &conf), &config.fs);

    const char* peer_ip = config.peer_bind.empty() ? "127.0.0.1" : config.peer_bind.c_str();
    PeerConfig peer_conf{
        .identity = &identity, .bind_ip = peer_ip, .port = config.peer_port,
        .peers = config.peers.data(), .peer_count = config.peers.size(),
        .account_routes = config.account_routes.data(), .account_route_count = config.account_routes.size(),
        .deliver_vouchers = true, .offers_per_turn = config.offers_per_turn,
        .redemptions_per_batch = config.redemptions_per_batch,
    };
    uint16_t peer_port = 0;
    conf.id = ACTOR_P2P;
    ActorThread* peer = fs ? start_peer(new_actor(szt, &conf), &peer_conf, &peer_port) : nullptr;
    sodium_memzero(&identity, sizeof(identity));

    ActorThread* http = nullptr;
    uint16_t http_port = 0;
#ifdef SZ_NODE_HTTP
    if (config.http_enabled && fs) {
        conf.id = ACTOR_RPC;
        size_t max_connections = config.http_max_connections ? config.http_max_connections : 32;
        HttpConfig http_conf{
            .port = config.http_port,
            .max_connections = max_connections,
            .bind_ip = config.http_bind.empty() ? nullptr : config.http_bind.c_str(),
            .static_dir = config.http_static_dir.empty() ? nullptr : config.http_static_dir.c_str(),
            .tls_cert = config.http_tls_cert.empty() ? nullptr : config.http_tls_cert.c_str(),
            .tls_key = config.http_tls_key.empty() ? nullptr : config.http_tls_key.c_str(),
        };
        http = start_http(new_actor(szt, &conf), &http_conf, &http_port);
    }
#endif

    int result = -1;
    if (fs && peer && (!config.http_enabled || http)) {
        if (http) {
            const char* ip = config.http_bind.empty() ? "127.0.0.1" : config.http_bind.c_str();
            std::printf("%s listening on %s:%u\n", config.http_tls_cert.empty() ? "HTTP" : "HTTPS",
                        ip, static_cast<unsigned>(http_port));
        }
        std::printf("Peer listening on %s:%u\n", peer_ip, static_cast<unsigned>(peer_port));
        std::fflush(stdout);
        result = run(szt);
    } else {
        std::fprintf(stderr, "Could not start %s\n", !fs ? "FS" : !peer ? "peer networking" : "HTTP");
    }
    if (result != 0) {
        stop(szt);
    }
    for (ActorThread* thread : {fs, peer, http}) {
        wait_on_actor_thread(thread);
        delete thread;
    }
    delete_sz(szt);
    return result == 0 ? 0 : 1;
}
