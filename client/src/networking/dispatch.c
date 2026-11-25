/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "client.h"
#include "networking/dispatch.h"
#include "networking/context.h"
#include "blob/blob_delete.h"
#include "blob/blob_get.h"
#include "package/package_load.h"
#include "blob/blob_put.h"
#include "account/login.h"
#include "feed/feed_page_requests.h"
#include "feed/recipient_page_requests.h"
#include "feed/feed_directory_requests.h"
#include "feed/feed_create.h"
#include "feed/post_publish.h"
#include "feed/voucher_queue.h"
#include "contacts/contact_page_requests.h"
#include "permissions/permission_requests.h"
#include "inbox/inbox_requests.h"
#include "inbox/voucher_page_requests.h"
#include "inbox/voucher_recovery.h"
#include "feed/feed_post_save.h"

static int send_buffered_request(struct Client* cli, ContextID id) {
    networker_stop_sending(&cli->net, id);
    return context_send_request(&cli->net, id);
}

const HandlerEntry handlers[HANDLER_ID_CAP] = {
    [HANDLER_ID_BLOB_DELETE] = {
        .parse_response = blob_delete_handle_response,
        .cleanup = blob_delete_cleanup,
        .sender = send_buffered_request,
    },
    [HANDLER_ID_VOUCHER_RECOVERY] = {
        .parse_response = voucher_recovery_response,
        .cleanup = voucher_recovery_cleanup,
        .sender = voucher_recovery_send,
    },
    [HANDLER_ID_INBOX_SUBMIT] = {
        .parse_response = inbox_submit_handle_response,
        .cleanup = inbox_submit_cleanup,
        .sender = send_buffered_request,
    },
    [HANDLER_ID_VOUCHER_ACK] = {
        .parse_response = voucher_ack_handle_response,
        .cleanup = voucher_ack_cleanup,
        .sender = send_buffered_request,
    },
    [HANDLER_ID_FEED_POST] = {
        .parse_response = feed_post_handle_response,
        .cleanup = feed_post_cleanup,
        .sender = feed_post_send_next,
    },
    [HANDLER_ID_VOUCHER_PAGE] = {
        .parse_response = voucher_page_handle_response,
        .cleanup = voucher_page_cleanup,
        .sender = send_buffered_request,
    },
    [HANDLER_ID_INBOX_PAGE] = {
        .parse_response = inbox_page_handle_response,
        .cleanup = inbox_page_cleanup,
        .sender = send_buffered_request,
    },
    [HANDLER_ID_VOUCHER_QUEUE] = {
        .parse_response = vouchers_queue_handle_response,
        .cleanup = vouchers_queue_cleanup,
        .sender = vouchers_queue_send_next,
    },
    [HANDLER_ID_RECIPIENT_PAGE] = {
        .parse_response = recipient_page_handle_response,
        .cleanup = recipient_page_cleanup,
        .sender = recipient_page_send_next,
    },
    [HANDLER_ID_PERMISSIONS] = {
        .parse_response = permissions_handle_response,
        .cleanup = permissions_cleanup,
        .sender = permissions_send,
    },
    [HANDLER_ID_CONTACT_PAGE] = {
        .parse_response = contact_page_handle_response,
        .cleanup = contact_page_cleanup,
    },
    [HANDLER_ID_FEED_CREATE] = {
        .parse_response = feed_create_handle_response,
        .cleanup = feed_create_cleanup,
        .sender = feed_create_send_next,
    },
    [HANDLER_ID_FEED_DIRECTORY] = {
        .parse_response = feed_directory_handle_response,
        .cleanup = feed_directory_cleanup,
    },
    [HANDLER_ID_POST_PUBLISH] = {
        .parse_response = post_publish_handle_response,
        .cleanup = post_publish_cleanup,
        .sender = post_publish_send_next,
    },
    [HANDLER_ID_PACKAGE_FILE] = {
        .parse_response = package_file_handle_response,
        .cleanup = package_file_cleanup,
    },
    [HANDLER_ID_BLOB_PUT] = {
        .parse_response = blob_put_handle_response,
        .cleanup = blob_put_cleanup,
        .sender = blob_put_send_next,
    },
    [HANDLER_ID_USER_DATA] = {
        .parse_response = login_handle_response,
        .cleanup = login_cleanup,
        .sender = login_send_next_page,
    },
    [HANDLER_ID_BLOB] = {
        .parse_response = blob_handle_response,
        .cleanup = blob_cleanup,
    },
    [HANDLER_ID_FEED_PAGE] = {
        .parse_response = feed_page_handle_response,
        .cleanup = feed_page_cleanup,
    },
};
