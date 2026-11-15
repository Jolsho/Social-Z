/*
 * Copyright (c) 2026 Jolsho
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "connection.h"
#include "sz_common/crypto.h"
#include <sodium/crypto_kx.h>

static Error stage_handshake(Connection& conn, P2P& peer) {
    Packet& packet = conn.wpkt_;
    packet.buff_ = grab_buff(peer.buffers_, KEY_SIZE);
    if (!packet.buff_) {
        return {-1, conn.id_, E_INTERNAL, conn.keys_.remote_auth_, "No handshake send buffer"};
    }

    // The authenticated header carries the version. The body is one ephemeral key.
    packet.set_code(ACTOR_P2P);
    packet.set_too(ACTOR_P2P);
    packet.set_version(conn.version_);
    packet.set_key(peer.keys_.pub);
    packet.set_len(KEY_SIZE);
    vec_write(packet.buff_, conn.keys_.session_.pub.b, KEY_SIZE);
    if (packet.encrypt_body(conn.keys_.tx_) != 0) {
        return {-1, conn.id_, E_INTERNAL, conn.keys_.remote_auth_, "Handshake encryption failed"};
    }
    return ESUCCESS;
}

static bool read_handshake(Connection& conn) {
    Packet& packet = conn.rpkt_;
    PktCode code;
    Actors destination;
    uint64_t version;
    packet.get_code(&code);
    packet.get_too(&destination);
    packet.get_version(&version);
    if (!packet.is_done() || code != ACTOR_P2P || destination != ACTOR_P2P || packet.request_id() ||
        packet.buff_->len != KEY_SIZE) {
        return false;
    }

    memcpy(conn.keys_.remote_session_.b, packet.buff_->b, KEY_SIZE);
    if (version < conn.version_) {
        conn.version_ = static_cast<uint8_t>(version);
    }
    return true;
}

Error conn::syn(Connection& conn, P2P& peer) {
    Error error = stage_handshake(conn, peer);
    if (!is_err(&error)) {
        conn.status_ = Status::CryptoAck;
    }
    return error;
}

Error conn::syn_ack(Connection& conn, P2P& peer) {
    Key claimed;
    conn.rpkt_.get_key(&claimed);
    auto citizen = peer.citizens_.map_.find(claimed);
    if (citizen == peer.citizens_.map_.end() || !citizen->second.is_trustworthy() ||
        auth_session_keys(&conn.keys_.rx_, &conn.keys_.tx_, &peer.keys_, &claimed, true) != 0 ||
        conn.rpkt_.decrypt_body(conn.keys_.rx_) != 0) {
        return {-1, conn.id_, E_BAD_ANON, {}, "Peer handshake authentication failed"};
    }

    conn.keys_.remote_auth_ = claimed;
    if (!read_handshake(conn)) {
        return {-1, conn.id_, E_MALFORMED, claimed, "Invalid peer handshake"};
    }

    Error error = stage_handshake(conn, peer);
    if (is_err(&error)) {
        return error;
    }

    // The response uses the static handshake keys. Subsequent packets use ephemeral keys.
    if (crypto_kx_server_session_keys(conn.keys_.rx_.b, conn.keys_.tx_.b,
            conn.keys_.session_.pub.b, conn.keys_.session_.priv.b,
            conn.keys_.remote_session_.b) != 0 || enable_epollout(conn, peer.chans_)) {
        return {-1, conn.id_, E_INTERNAL, claimed, "Could not start peer session"};
    }

    conn.status_ = Status::Live;
    peer.key_to_conn_.try_emplace(claimed, conn.id_);
    return ESUCCESS;
}

Error conn::ack(Connection& conn, P2P& peer) {
    Key claimed;
    conn.rpkt_.get_key(&claimed);
    if (!(claimed == conn.keys_.remote_auth_) || !read_handshake(conn) ||
        crypto_kx_client_session_keys(conn.keys_.rx_.b, conn.keys_.tx_.b,
            conn.keys_.session_.pub.b, conn.keys_.session_.priv.b,
            conn.keys_.remote_session_.b) != 0) {
        return {-1, conn.id_, E_MALFORMED, conn.keys_.remote_auth_, "Invalid peer handshake reply"};
    }

    if ((!conn.pending_ids_.empty() || !conn.direct_packets_.empty()) &&
        enable_epollout(conn, peer.chans_)) {
        return {-1, conn.id_, E_INTERNAL, conn.keys_.remote_auth_, "Could not start peer session"};
    }
    conn.status_ = Status::Live;
    return ESUCCESS;
}
