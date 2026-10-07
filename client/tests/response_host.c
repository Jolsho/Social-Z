/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "sz_client/client.h"
#include <assert.h>

// Whole-slice operation fixtures must never pause. context.c tests flow control separately.
void response_pause(struct Client* cli, ContextID id) {
    (void)cli;
    (void)id;
    assert(0 && "unexpected response pause");
}

void response_resume(struct Client* cli, ContextID id) {
    (void)cli;
    (void)id;
    assert(0 && "unexpected response resume");
}
