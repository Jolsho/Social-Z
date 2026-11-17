/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#pragma once

#include "networking/networker.h"

#define HANDLER_ID_USER_DATA 0
#define HANDLER_ID_BLOB 1
#define HANDLER_ID_FEED_PAGE 2
#define HANDLER_ID_BLOB_PUT 3
#define HANDLER_ID_PACKAGE_FILE 4
#define HANDLER_ID_POST_PUBLISH 5
#define HANDLER_ID_FEED_DIRECTORY 6
#define HANDLER_ID_FEED_CREATE 7
#define HANDLER_ID_CONTACT_PAGE 8
#define HANDLER_ID_PERMISSIONS 9
#define HANDLER_ID_RECIPIENT_PAGE 10
#define HANDLER_ID_VOUCHER_QUEUE 11
#define HANDLER_ID_INBOX_PAGE 12
#define HANDLER_ID_VOUCHER_PAGE 13
#define HANDLER_ID_FEED_POST 14
#define HANDLER_ID_VOUCHER_ACK 15
#define HANDLER_ID_CAP 16

extern const HandlerEntry handlers[HANDLER_ID_CAP];
