/*
 * Copyright (c) 2026 Jolsho
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#pragma once
#include "sz_node/actor.h"
#include <sodium/crypto_aead_chacha20poly1305.h>
#include "sz_common/buffers.h"
#include <arpa/inet.h>
#include <cstddef>
#include <cstdlib>
#include <cstring>
#include <sodium/randombytes.h>

using PeerRequestID = uint32_t;

class Packet {

private:
    bool done = false;

    // PREFIX 
    static constexpr size_t LEN_OFF     = 0;
    static constexpr size_t LEN_LEN     = sizeof(uint64_t);

    static constexpr size_t VERSION_OFF = LEN_OFF + LEN_LEN;
    static constexpr size_t VERSION_LEN = sizeof(uint64_t);

    static constexpr size_t PUB_KEY_OFF = VERSION_OFF + VERSION_LEN;
    static constexpr size_t PUB_KEY_LEN = sizeof(Key);

    static constexpr size_t NONCE_OFF   = PUB_KEY_OFF + PUB_KEY_LEN;
    static constexpr size_t NONCE_LEN   = sizeof(Nonce);

    static constexpr size_t CODE_OFF    = NONCE_OFF + NONCE_LEN;
    static constexpr size_t CODE_LEN    = sizeof(PktCode);

    static constexpr size_t TOO_OFF     = CODE_OFF + CODE_LEN;
    static constexpr size_t TOO_LEN     = sizeof(Actors);

    static constexpr size_t REQUEST_ID_OFF = TOO_OFF + TOO_LEN;
    static constexpr size_t REQUEST_ID_LEN = sizeof(PeerRequestID);

    // Everything before the tag is authenticated, including the routing fields.
    static constexpr size_t TAG_OFF     = REQUEST_ID_OFF + REQUEST_ID_LEN;
    static constexpr size_t TAG_LEN     = crypto_aead_chacha20poly1305_ABYTES;

public:
    inline bool is_done() { return done; }

    static constexpr size_t MAX_LEN     = BUFF_1M;
    static constexpr size_t PREFIX_LEN  = TAG_OFF + TAG_LEN;

    uint64_t        prefix_cursor_ = 0;
    uint8_t         prefix_[PREFIX_LEN]{};

    uint64_t        body_cursor_ = 0;
    Vec*            buff_ = nullptr;


    inline Packet(Vec* buff = nullptr) { buff_ = buff; }
    inline uint8_t* get_prefix_cursor() { return prefix_ + prefix_cursor_; }
    inline uint8_t* get_body_cursor() { return &buff_->b[body_cursor_]; }

    inline void get_len(uint64_t* len)  { memcpy(len, prefix_ + LEN_OFF, LEN_LEN); }
    inline void set_len(uint64_t len)   { memcpy(prefix_ + LEN_OFF, &len, LEN_LEN); }

    inline void get_key(Key* key)       { memcpy(key->b, prefix_ + PUB_KEY_OFF, PUB_KEY_LEN); }
    inline void set_key(const Key& key) { memcpy(prefix_ + PUB_KEY_OFF, key.b, KEY_SIZE); }

    inline void get_version(uint64_t* v) { memcpy(v, prefix_ + VERSION_OFF, VERSION_LEN); }
    inline void set_version(uint64_t v) { memcpy(prefix_ + VERSION_OFF, &v, VERSION_LEN); }

    inline void get_nonce(Nonce& n)     { memcpy(&n, prefix_ + NONCE_OFF, NONCE_LEN); }
    inline void new_nonce()             { randombytes_buf(prefix_ + NONCE_OFF, NONCE_LEN); }

    inline uint8_t* get_tag()           { return prefix_ + TAG_OFF; }

    inline void get_code(PktCode* c)    { memcpy(c, prefix_ + CODE_OFF, CODE_LEN); }
    inline void set_code(PktCode c)     { memcpy(prefix_ + CODE_OFF, &c, CODE_LEN); }

    inline void get_too(Actors* c)     { memcpy(c, prefix_ + TOO_OFF, TOO_LEN); }
    inline void set_too(Actors c)     { memcpy(prefix_ + TOO_OFF, &c, TOO_LEN); }

    PeerRequestID request_id() const {
        PeerRequestID id;
        memcpy(&id, prefix_ + REQUEST_ID_OFF, REQUEST_ID_LEN);
        return ntohl(id);
    }

    void set_request_id(PeerRequestID id) {
        id = htonl(id);
        memcpy(prefix_ + REQUEST_ID_OFF, &id, REQUEST_ID_LEN);
    }

    void wipe() {
        memset(prefix_, 0, sizeof(prefix_));
        if (buff_) {
            memset(buff_->b, 0, buff_->cap);
            buff_->c = buff_->b;
            buff_->len = 0;
        }
        body_cursor_    = 0;
        prefix_cursor_  = 0;
        done = false;
    }

    int decrypt_body(Key& rx_key) {
        uint64_t len;
        get_len(&len);
        if (!buff_ || len > buff_->cap || len > MAX_LEN) {
            return -1;
        }

        int r = crypto_aead_chacha20poly1305_decrypt_detached(
            buff_->b, NULL,
            buff_->b, len,
            get_tag(),
            prefix_, TAG_OFF,
            prefix_ + NONCE_OFF,
            rx_key.b
        );
        if (r != 0) {
            return r;
        }

        buff_->len = len;
        buff_->c = buff_->b;
        done = true;

        return 0;
    }

    int encrypt_body(Key& tx_key) {
        uint64_t len;
        get_len(&len);
        if (!buff_ || len > buff_->cap || len > MAX_LEN) {
            return -1;
        }
        new_nonce();

        return crypto_aead_chacha20poly1305_encrypt_detached(
            buff_->b,
            get_tag(), NULL,
            buff_->b, len,
            prefix_, TAG_OFF,
            NULL,
            prefix_ + NONCE_OFF, tx_key.b
        );
    }
};
