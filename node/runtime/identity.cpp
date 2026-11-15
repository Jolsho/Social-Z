/*
 * Copyright (c) 2026 Jolsho
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "sz_node/utils/identity.h"
#include "sz_common/crypto.h"
#include <fcntl.h>
#include <sodium.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

bool load_node_identity(KeyPair& keys, const char* path) {
    int key_fd = open(path, O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (key_fd < 0) {
        return false;
    }

    if (flock(key_fd, LOCK_EX) != 0) {
        close(key_fd);
        return false;
    }

    struct stat info{};
    int r = fstat(key_fd, &info);
    if (r == 0 && !S_ISREG(info.st_mode)) {
        r = -1;
    }
    if (r == 0 && info.st_size == 0) {
        r = new_keypair(&keys);
        if (r == 0 &&
            (write(key_fd, keys.priv.b, SIGNING_KEY_SIZE) != SIGNING_KEY_SIZE || fsync(key_fd) != 0)) {
            ftruncate(key_fd, 0);
            r = -1;
        }
    } else if (r == 0 && info.st_size == SIGNING_KEY_SIZE) {
        SigningKey saved{};
        r = read(key_fd, saved.b, sizeof(saved)) == sizeof(saved) ? 0 : -1;
        if (r == 0) {
            r = crypto_sign_seed_keypair(keys.pub.b, keys.priv.b, saved.b);
            if (r == 0 && sodium_memcmp(saved.b, keys.priv.b, sizeof(saved)) != 0) {
                r = -1;
            }
        }
        sodium_memzero(&saved, sizeof(saved));
    } else {
        r = -1;
    }
    close(key_fd);
    if (r != 0) {
        sodium_memzero(&keys, sizeof(keys));
    }
    return r == 0;
}
