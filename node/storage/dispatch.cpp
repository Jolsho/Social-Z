/*
 * Copyright (c) 2026 Jolsho
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "storage_actor.h"
#include "outbox.h"
#include "permissions.h"
#include "vouchers.h"

void StorageActor::handle_internal_msgs() {
    while (Msg* msg = consume_msg(in_msgs_)) {
        Msg* returned = nullptr;
        int return_code = msg->code;
        if (msg->from != ACTOR_FS) {
            // A live request may need an error reply as well as its input buffer back.
            size_t needed = msg->is_wiped ? 1 : 2;
            if (free_out_msgs_->size_ - free_out_msgs_->cursor_ < needed ||
                (msg->reliable &&
                 (!msg_has_room(free_out_msgs_, PRIORITY_CONT) ||
                  (!msg->is_wiped && !msg_has_room(free_out_msgs_, PRIORITY_WORK))))) {
                unconsume_msg(in_msgs_);
                break;
            }
            returned = consume_msg(free_out_msgs_);
        }
        if (!msg->is_wiped) {
            bool blob_request = msg->code >= FS_BLOB_REQUEST && msg->code <= FS_BLOB_ABORT;
            bool redemption = msg->code == FS_VOUCHER_REDEEM || msg->code == FS_VOUCHER_STAGE ||
                (blob_request && msg->code != FS_BLOB_REQUEST);
            bool batch_request = msg->code == FS_PERMISSION_BATCH || msg->code == FS_VOUCHER_BATCH ||
                msg->code == FS_QUEUE_INBOX;
            std::optional<BlobReply> reply;
            if (msg->from == ACTOR_P2P && redemption) {
                if (msg->reliable) {
                    reply = handle_blob_message(blobs_, locals_, db_, buffers_, *msg);
                }
            } else if (blob_request || batch_request || msg->code == FS_VOUCHER_REDEEM ||
                       msg->code == FS_VOUCHER_STAGE || msg->code == FS_VOUCHER_INBOX_GET ||
                       msg->code == FS_VOUCHER_INBOX_ACK || msg->code == FS_INBOX_GET) {
                if (msg->from == ACTOR_RPC) {
                    if (msg->code == FS_PERMISSION_BATCH) {
                        reply = handle_permission_batch(blobs_, db_, locals_, buffers_, *msg);
                    } else if (msg->code == FS_VOUCHER_BATCH) {
                        reply = handle_voucher_batch(db_, locals_, buffers_, *msg);
                    } else if (msg->code == FS_QUEUE_INBOX) {
                        reply = queue_inbox_message(db_, locals_, buffers_, *msg);
                    } else if (msg->code == FS_VOUCHER_INBOX_GET) {
                        reply = get_ready_vouchers(db_, locals_, buffers_, *msg);
                    } else if (msg->code == FS_VOUCHER_INBOX_ACK) {
                        reply = ack_ready_vouchers(db_, locals_, buffers_, *msg);
                    } else if (msg->code == FS_INBOX_GET) {
                        reply = get_inbox_page(inbox_, locals_, buffers_, *msg);
                    } else if (blob_request) {
                        reply = handle_blob_message(blobs_, locals_, db_, buffers_, *msg);
                    }
                }
            } else if (msg->code == FS_OUTBOX_PULL || msg->code == FS_OUTBOX_UPDATE) {
                if (msg->from == ACTOR_P2P && msg->reliable) {
                    reply = msg->code == FS_OUTBOX_PULL
                        ? pull_outbox(db_, locals_, buffers_, *msg) : update_outbox(db_, *msg);
                }
            } else if (msg->code == FS_REDEMPTION_PULL || msg->code == FS_REDEMPTION_UPDATE) {
                if (msg->from == ACTOR_P2P && msg->reliable) {
                    reply = msg->code == FS_REDEMPTION_PULL
                        ? pull_pending_vouchers(db_, buffers_, *msg) : update_pending_voucher(db_, *msg);
                }
            } else if (msg->code == FS_VOUCHER_OFFER) {
                if (msg->from == ACTOR_P2P && msg->reliable) {
                    reply = admit_voucher_offer(db_, locals_, blobs_.max_put_bytes, buffers_, *msg);
                }
            } else if (msg->code == FS_INBOX_DELIVERY) {
                if (msg->from == ACTOR_P2P && msg->reliable) {
                    reply = admit_inbox_delivery(inbox_, locals_, buffers_, *msg);
                }
            }

            if (reply) {
                return_code = reply->code;
                *consume_msg(free_out_msgs_) = Msg{
                    .too = msg->from,
                    .from = ACTOR_FS,
                    .reliable = msg->reliable,
                    .id = msg->id,
                    .code = reply->code,
                    .priority = PRIORITY_WORK,
                    .data = reply->body,
                };
            }
        }

        // Returning the input buffer is separate from sending a reply.
        if (returned) {
            *returned = *msg;
            msg_wipe(returned);
            if (msg->reliable) {
                returned->id = msg->id;
                returned->code = return_code;
            }
            returned->too = msg->from;
            returned->priority = PRIORITY_CONT;
        } else {
            put_buff(buffers_, msg->data);
        }
        msg->data = nullptr;
    }
}
