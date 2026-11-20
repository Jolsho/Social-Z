/*
 * Copyright (c) 2026 Jolsho
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "storage_actor.h"
#include "outbox.h"
#include "permissions.h"
#include "vouchers.h"
#include "sz_common/paths.h"
#include <algorithm>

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
                        reply = handle_permission_batch(db_, locals_, buffers_, *msg);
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
                        ? pull_outbox(db_, buffers_, *msg) : update_outbox(db_, *msg);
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
            } else if (msg->data && msg->data->len > sizeof(FS_PATH)) {
                handle_fs_path(msg);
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

void StorageActor::handle_fs_path(Msg* msg) {
    Error error{.id = msg->id};
    FS_PATH path;
    msg->data->c = msg->data->b;
    vec_read(msg->data, &path, sizeof(path));

    if (msg->from == ACTOR_P2P) {
        switch (path) {
            case FS_VOUCHER:
                voucher(msg, error);
                break;
            case FS_REDEEM:
                redeem_remote(msg, error);
                break;
            case FS_REWARD:
                reward(msg, error);
                break;
            case FS_GIVE:
                give_remote(msg, error);
                break;
            case FS_SETTLE:
                settle_remote(msg, error);
                break;
            case FS_ASK:
                ask_remote(msg, error);
                break;
            case FS_REVOKE:
                revoke_remote(msg, error);
                break;
            default:
                error.msg = "FS_internal_remote() :: invalid path";
                error.code = E_MALFORMED;
                break;
        }
    } else {
        switch (path) {
            case FS_REDEEM:
                redeem_local(msg, error);
                break;
            case FS_GIVE:
                give_local(msg, error);
                break;
            case FS_SETTLE:
                settle_local(msg, error);
                break;
            case FS_ASK:
                ask_local(msg, error);
                break;
            case FS_REVOKE:
                revoke_local(msg, error);
                break;
            default:
                error.msg = "FS_internal_local() :: invalid path";
                error.code = E_MALFORMED;
                break;
        }
    }

    if (is_err(&error)) {
        handle_err(error, static_cast<Actors>(msg->from));
    }
}

void StorageActor::handle_outbound() {
    const int MAX_OUTS_PER_ROUND = 8;
    constexpr uint64_t LEGACY_TRANSFER_CHUNK_SIZE = 65386;
    for (int i = 0; i < MAX_OUTS_PER_ROUND && !outbound_.empty(); i++) {
        Session& s = outbound_.front();

        Msg* m = consume_msg(free_out_msgs_);
        if (!m) break;

        m->priority = PRIORITY_WORK;
        uint64_t si = std::min(LEGACY_TRANSFER_CHUNK_SIZE,
                               s.file->size - s.byte_count + SID_SZ + sizeof(uint64_t));
        m->data = grab_buff(buffers_, si);
        m->too = s.actor;

        FS_PATH p = FS_REWARD;
        vec_write(m->data, &p, sizeof(FS_PATH));
        vec_write(m->data, s.id.data(), s.id.size());

        if (lseek(s.file->fd, s.byte_count,  SEEK_SET) < 0) {
            handle_err({
                .code = E_INTERNAL,
                .key = s.voucher.recipient,
                .msg = "Failed to seek in file to outbound session."
            }, (Actors)s.actor);

            if (s.file->ref_count == 1) {
                close(s.file->fd);
                open_files_.erase(s.file->hash);
            }
            outbound_.pop_front();
            unconsume_msg(free_out_msgs_);

            continue;
        }


        size_t remaining = vec_remaining(m->data) - sizeof(uint64_t);

        uint8_t* len_c = m->data->c;
        uint64_t len = 0;

        int n = 0;
        while (n > 0 && 0 < remaining) {
            n = read(s.file->fd ,m->data->c, remaining);

            if (n > 0) {
                m->data->c += n;
                m->data->len += n;
                len += n;
                remaining -= n;
            } else if (n == 0) {
                break;
            }
        }

        s.byte_count += len;
        if (n < 0 || s.byte_count > s.file->size) {
            handle_err({
                .r = n,
                .code = E_INTERNAL,
                .key = s.voucher.recipient,
                .msg = "Failed to read chunk from file to outbound session."
            }, (Actors)s.actor);

            if (s.file->ref_count == 1) {
                close(s.file->fd);
                open_files_.erase(s.file->hash);
            }
            outbound_.pop_front();
            unconsume_msg(free_out_msgs_);
            continue;
        }

        memcpy(len_c, &len, sizeof(uint64_t));

        if (s.byte_count == s.file->size) {
            if (s.file->ref_count == 1) {
                close(s.file->fd);
                open_files_.erase(s.file->hash);
            }
            outbound_.pop_front();
        }
    }
}
