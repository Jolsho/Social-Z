/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "pkt.h"
#include "sz_common/requests/voucher_batch.h"
#include <cassert>
#include <sodium.h>

int main() {
    assert(sodium_init() >= 0);
    Key session{}, sender{};
    randombytes_buf(session.b, KEY_SIZE);
    randombytes_buf(sender.b, KEY_SIZE);

    uint8_t body[VOUCHER_SUBMISSION_SIZE];
    randombytes_buf(body, sizeof(body));
    Vec* outgoing = new_vec(sizeof(body));
    Vec* incoming = new_vec(sizeof(body));
    assert(outgoing && incoming && vec_write(outgoing, body, sizeof(body)));

    Packet sent(outgoing);
    sent.set_len(sizeof(body));
    sent.set_version(1);
    sent.set_key(sender);
    sent.set_code(PEER_VOUCHER_OFFER);
    sent.set_too(ACTOR_FS);
    sent.set_request_id(0x10203041);
    assert(sent.encrypt_body(session) == 0);

    Packet received(incoming);
    size_t first = 5;
    memcpy(received.get_prefix_cursor(), sent.get_prefix_cursor(), first);
    received.prefix_cursor_ = first;
    memcpy(received.get_prefix_cursor(), sent.get_prefix_cursor() + first, Packet::PREFIX_LEN - first);
    memcpy(incoming->b, outgoing->b, sizeof(body));

    // The code, destination, and request ID are authenticated with the body.
    received.set_code(PEER_VOUCHER_OFFER_REPLY);
    assert(received.decrypt_body(session) != 0 && !received.is_done());
    received.set_code(PEER_VOUCHER_OFFER);
    received.set_too(ACTOR_RPC);
    memcpy(incoming->b, outgoing->b, sizeof(body));
    assert(received.decrypt_body(session) != 0 && !received.is_done());
    received.set_too(ACTOR_FS);
    received.set_request_id(0x10203051);
    memcpy(incoming->b, outgoing->b, sizeof(body));
    assert(received.decrypt_body(session) != 0 && !received.is_done());
    received.set_request_id(sent.request_id());
    memcpy(incoming->b, outgoing->b, sizeof(body));
    assert(received.decrypt_body(session) == 0 && received.is_done());

    uint64_t length, version;
    Key peer;
    PktCode code;
    Actors destination;
    received.get_len(&length);
    received.get_version(&version);
    received.get_key(&peer);
    received.get_code(&code);
    received.get_too(&destination);
    assert(length == sizeof(body) && version == 1);
    assert(code == PEER_VOUCHER_OFFER && destination == ACTOR_FS);
    assert(received.request_id() == 0x10203041);
    assert(memcmp(peer.b, sender.b, KEY_SIZE) == 0);
    assert(incoming->len == sizeof(body) && memcmp(incoming->b, body, sizeof(body)) == 0);

    uint8_t* bytes = incoming->b;
    received.wipe();
    assert(!received.is_done() && incoming->b == bytes && incoming->len == 0);
    free_vec(incoming);
    free_vec(outgoing);
}
