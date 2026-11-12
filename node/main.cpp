/*
 * Copyright (c) 2026 Jolsho
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "config.h"
#include "sz_node/actor.h"
#include "sz_node/sz.h"
#include "sz_node/db.h"
#include "sz_node/fs.h"
#include "sz_node/log.h"
#include "sz_node/p2p.h"
#include <cstdio>
#include <cstring>

#ifdef SZ_NODE_HTTP
#include "sz_node/http.h"
#include <sodium.h>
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

    SZT* szt = new_sz();
    if (!szt) {
        std::fprintf(stderr, "Could not initialize the node\n");
        return 1;
    }

#ifdef SZ_NODE_HTTP
    if (config.http_enabled && (sodium_init() < 0 || stop_on_signal(szt) != 0)) {
        std::fprintf(stderr, "Could not initialize crypto or shutdown signals\n");
        delete_sz(szt);
        return 1;
    }
#endif

    ActorThread* db = nullptr;
    ActorThread* log = nullptr;
    ActorThread* p2p = nullptr;
    ActorThread* http = nullptr;
    ActorConfig conf = default_actor_config(ACTOR_DB, config.http_enabled ? 64 : 256);
    DBConfig db_conf{};
    LogConfig log_conf{};
    P2PConfig p2p_conf{};

    if (!config.http_enabled) {
        db = start_db(new_actor(szt, &conf), &db_conf);
    }

    conf.id = ACTOR_FS;
    ActorThread* fs = start_fs(new_actor(szt, &conf), &config.fs);

    if (!config.http_enabled) {
        conf.id = ACTOR_LEDG;
        new_actor(szt, &conf);

        conf.id = ACTOR_LOG;
        log = start_log(new_actor(szt, &conf), &log_conf);

        conf.id = ACTOR_P2P;
        p2p = start_p2p(new_actor(szt, &conf), &p2p_conf);
    }

#ifdef SZ_NODE_HTTP
    if (config.http_enabled && fs) {
        conf.id = ACTOR_RPC;
        HttpConfig http_conf{.port = config.http_port, .max_connections = 32};
        uint16_t port = 0;
        http = start_http(new_actor(szt, &conf), &http_conf, &port);
        if (http) {
            std::printf("HTTP listening on 127.0.0.1:%u\n", static_cast<unsigned>(port));
            std::fflush(stdout);
        }
    }
    if (config.http_enabled && !http) {
        std::fprintf(stderr, "Could not start %s\n", fs ? "HTTP on loopback" : "FS");
    }
#endif

    int result = !config.http_enabled || http ? run(szt) : -1;
    if (result != 0) {
        stop(szt);
    }
    for (ActorThread* thread : {db, fs, log, p2p, http}) {
        wait_on_actor_thread(thread);
        delete thread;
    }
    delete_sz(szt);
    return result == 0 ? 0 : 1;
}
