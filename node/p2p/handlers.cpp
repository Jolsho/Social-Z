/*
 * Copyright (c) 2026 Jolsho
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "sz_common/paths.h"
#include "connection.h"
#include "manager.h"
#include "pkt.h"
#include "sz_common/crypto.h"
#include "sz_node/fs.h"
#include "sz_node/utils/error.h"

bool P2P::queue_peer_packet(ConnID id, Msg& msg, PeerRequestID request_id) {
    if (!id || id >= connections_.size() || msg.is_wiped || msg.owned_fd ||
        !msg.data || !msg.data->b ||
        !msg.data->len || msg.data->len > msg.data->cap || msg.data->len > Packet::MAX_LEN ||
        msg.code < 0 || msg.code > INT16_MAX || msg.from >= ACTOR_COUNT ||
        (msg.too != ACTOR_FS && msg.too != ACTOR_P2P)) {
        return false;
    }

    Connection& conn = connections_[id];
    if ((conn.status_ != conn::Status::Live && conn.status_ != conn::Status::CryptoAck) ||
        conn.direct_packets_.size() >= conn::MAX_PENDING_OUT) {
        return false;
    }

    conn.direct_packets_.push_back({msg, request_id});
    if (conn.status_ == conn::Status::Live && !conn::is_epollout_enabled(conn) &&
        conn::enable_epollout(conn, chans_)) {
        conn.events_ &= ~EPOLLOUT;
        conn.direct_packets_.pop_back();
        return false;
    }
    msg.data = nullptr;
    return true;
}

void P2P::return_peer_packet(Msg& msg, int result) {
    if (msg.from == ACTOR_P2P) {
        put_buff(buffers_, msg.data);
        return;
    }

    // Preserve the caller's correlation ID while returning its original buffer.
    auto id = msg.id;
    msg_wipe(&msg);
    msg.too = msg.from;
    msg.id = id;
    msg.code = result;
    msg.priority = PRIORITY_CONT;
    *consume_msg(free_out_msgs_) = msg;
}

Error P2P::writeable_conn(Connection& conn) {
    while (msg_has_room(free_out_msgs_, PRIORITY_CONT)) {
        int mid;
        Error error = conn::write_(conn, *this, mid);
        if (mid == conn::DIRECT_PACKET_ID) {
            return_peer_packet(conn.direct_packets_.front().msg, P2P_SEND_COMPLETE);
            conn.direct_packets_.pop_front();
            continue;
        }
        if (is_err(&error) || mid < 0) {
            return error;
        }

        bool scheduled = false;
        while (auto next = messenger_.next(mid)) {
            Key key = std::get<0>(*next);
            ConnID id;
            auto result = connect(key, &id);
            if (result && is_err(&*result)) {
                continue;
            }

            Connection& target = connections_[id];
            if (target.pending_ids_.size() >= conn::MAX_PENDING_OUT) {
                continue;
            }
            target.pending_ids_.push_back(mid);
            if (target.status_ == conn::Status::Live && !conn::is_epollout_enabled(target)) {
                conn::enable_epollout(target, chans_);
            }
            scheduled = true;
            break;
        }

        if (!scheduled) {
            auto sent = messenger_.remove(mid);
            if (sent && sent->data) {
                if (sent->from == ACTOR_P2P) {
                    put_buff(buffers_, sent->data);
                } else {
                    sent->priority = PRIORITY_CONT;
                    *consume_msg(free_out_msgs_) = *sent;
                }
            }
        }
    }
    // Recheck writability after the actor has had a chance to return buffers.
    conn::enable_epollout(conn, chans_);
    return ESUCCESS;
}

Error P2P::readable_conn(Connection& conn) {
    Packet& packet = conn.rpkt_;
    while (true) {
        Error error = conn::read_(conn, buffers_);
        if (!is_err(&error)) {
            if (!packet.buff_ || !packet.buff_->len) {
                return ESUCCESS; // An incomplete packet still owns its buffer.
            }

            if (conn.status_ == conn::Status::CryptoSynAck) {
                error = conn::syn_ack(conn, *this);
            } else if (conn.status_ == conn::Status::CryptoAck) {
                error = conn::ack(conn, *this);
            } else if (conn.status_ == conn::Status::Live && packet.is_done()) {
                PktCode code;
                Actors destination;
                packet.get_code(&code);
                packet.get_too(&destination);

                if (code == PEER_VOUCHER_OFFER || code == PEER_VOUCHER_OFFER_REPLY) {
                    if (destination == ACTOR_P2P) {
                        error = handle_voucher_packet(conn, code);
                    } else {
                        error = {-1, conn.id_, E_MALFORMED, conn.keys_.remote_auth_,
                                 "Invalid voucher packet destination"};
                    }
                } else if (destination == ACTOR_P2P) {
                    error = p2p_protocols(conn);
                } else if (destination != ACTOR_FS) {
                    error = {-1, conn.id_, E_UNAUTHORIZED, conn.keys_.remote_auth_,
                             "Invalid peer destination"};
                } else if (msg_has_room(free_out_msgs_, PRIORITY_WORK)) {
                    // Transfer the completed body and take a new buffer for the next packet.
                    *consume_msg(free_out_msgs_) = Msg{
                        .too = destination,
                        .from = ACTOR_P2P,
                        .id = conn.id_,
                        .code = code,
                        .priority = PRIORITY_WORK,
                        .data = packet.buff_,
                    };
                    packet.buff_ = nullptr;
                } else {
                    error = {-1, conn.id_, E_INTERNAL, conn.keys_.remote_auth_,
                             "Peer actor queue is full"};
                }
            }
        }

        packet.wipe();
        put_buff(buffers_, packet.buff_);
        packet.buff_ = nullptr;
        if (is_err(&error)) {
            return error;
        }

        // Drain the socket before returning to edge-triggered epoll.
    }
}

Error P2P::p2p_protocols(Connection& c) {
    int mid = messenger_.new_msg(NULL);
    Msg& msg = messenger_.get_mut_msg(mid);
    Error e = ESUCCESS;

    PktCode code;
    c.rpkt_.get_code(&code);

    if (code == P2P_PING) {

        msg.code = P2P_PONG;
        msg.too = ACTOR_P2P;
        msg.from = ACTOR_P2P;
        msg.is_wiped = false;
        msg.priority = PRIORITY_WORK;
        msg.data = grab_buff(buffers_, c.rpkt_.buff_->len);
        vec_read(c.rpkt_.buff_, msg.data, msg.data->len);

    } else if (code == P2P_PONG) {
        // TODO -- record
    }

    if (is_err(&e)) {
        auto r = messenger_.remove(mid);
        if (r.has_value()) {
            Msg& m = r.value();
            put_buff(buffers_, m.data);
        }
        return e;
    }
    c.pending_ids_.push_back(mid);

    return ESUCCESS;
}


void P2P::handle_error(Error e) {
    if (key_is_zero(&e.key) && e.id < connections_.size()) {
        e.key = connections_[e.id].keys_.remote_auth_;
    }
    // TODO --> if E == E_BAD_ANON record IP
    // if IP happens multiple times then ban IP
    // using the ip socet or whatever...
    // this shit should be done in citizen I think.
    // we just make sure to pass the ip and key and error


    auto entry = citizens_.map_.find(e.key);
    if (entry != citizens_.map_.end()) {
        Citizen& citizen = entry->second;
        citizen.record_infringement(e.code);
        if (!citizen.is_trustworthy()) {
            if (e.id == 0) {
                auto it = key_to_conn_.find(e.key);
                if (it != key_to_conn_.end()) {
                    remove_socket(it->second);
                }
            } else {
                remove_socket(e.id);
            }
        }
    }
    log_msg(logr_, e.msg, e.r, e.code);
}

Error P2P::handle_msg(Msg* msg) {
    if (msg->from == ACTOR_FS && !msg->is_wiped &&
        (msg->code == FS_OUTBOX_REPLY || msg->code == FS_OUTBOX_FAILED)) {
        handle_outbox_reply(*msg);
        return ESUCCESS;
    }

    if (msg->from == ACTOR_FS && !msg->is_wiped &&
        (msg->code == FS_VOUCHER_OFFER_REPLY || msg->code == FS_VOUCHER_OFFER_FAILED)) {
        return_voucher_admission(*msg);
        return ESUCCESS;
    }

    if (!msg->is_wiped && msg->code >= E_SUCCESS) {
        // REGULAR INTERNAL MSG
        switch (msg->code) {
            case P2P_CLOSE_CONN: {
                remove_socket(msg->id);
                break;
            }

            case P2P_NEW_CONN: {
                Key pubkey;
                vec_read(msg->data, pubkey.b, KEY_SIZE);

                ConnID id;
                auto res = connect(pubkey, &id);
                if (res.has_value() && is_err(&res.value())) return res.value();
                
                break;
            }

            case P2P_BROADCAST: {
                int mid = messenger_.new_msg(msg);
                auto next = messenger_.next(mid);
                if (!next.has_value()) {
                    // This should never happen.
                    auto m = messenger_.remove(mid);
                    if (m.has_value()) {
                        Msg& mm = m.value();
                        mm.too = mm.from;
                        mm.priority = PRIORITY_CONT;
                        *consume_msg(free_out_msgs_) = mm;
                    }
                    return Error{ .r = -1, .msg = "Failed Broadcast" };
                }

                auto [key, _] = next.value();
                ConnID id = msg->id;

                Connection &conn = connections_[id];
                if (memcmp(conn.keys_.remote_auth_.b, key.b, KEY_SIZE) != 0) {
                    auto r = connect(key, &id);
                    if (r.has_value() && is_err(&r.value())) return r.value();
                    conn = connections_[id];
                }

                if (conn.pending_ids_.size() >= conn::MAX_PENDING_OUT)  {
                    return {-1,  conn.id_, E_INTERNAL, conn.keys_.remote_auth_, "Write Buffer CAP reached."};
                }
                conn.pending_ids_.push_back(mid);

                if (conn.status_ == conn::Status::Live && !conn::is_epollout_enabled(conn)) {
                        conn::enable_epollout(conn, chans_);
                }
                /*
                    TODO -- 
                        need a way to be able to broadcast multiple chunks.

                        also we shouldnt be sending sequentially.
                        it should be a few at a time.

                        When they finally do connect or whatever:
                            - check for broadcast ID.
                            - get and marshal msg from broadcaster.
                                - make sure not already sending msg.
                                - if so wait until that finishes.
                            - keep track of msg idx(pack broadcast_id with an idx)
                            - if last pkt try to lead next recipient
                                - if no more and your last sending destroy broadcaster
                                    - this might not be right...
                                        - because of multiple chunks
                */
                break;
            }

            default: {
                return {-1,  0, E_INTERNAL, "Invalid msg code."};
                break;
            }
        }

    } else if (!msg->is_wiped) {

        // INTERNAL ERROR MSG
        Error e {};
        unmarshal_error(&e, msg);
        handle_error(e);
    }

    if (!msg->is_wiped) msg_wipe(msg);

    if (msg->from == ACTOR_P2P && msg->data) {

        put_buff(buffers_, msg->data);

    } else if (msg->from != ACTOR_P2P && msg->data) {
        msg->priority = PRIORITY_CONT;
        *consume_msg(free_out_msgs_) = *msg;
    }
    return ESUCCESS;
}
