/*
 * Copyright (c) 2026 Jolsho
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#pragma once
#include "sz_common/codec.h"

namespace peer {

struct Networker;

bool listen_peer(Networker& net, const char* bind_ip, uint16_t& port);
void accept_peer(Networker& net);

void trust_peer(Networker& net, const Key& key);
bool trusted_peer(const Networker& net, const Key& key);
bool set_peer_address(Networker& net, const Key& key, const char* address, uint16_t port);
ConnID connect_peer(Networker& net, const Key& key);

}
