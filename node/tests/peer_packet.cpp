/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "connection.h"
#include "sz_common/crypto.h"
#include "sz_common/requests/voucher_batch.h"
#include "sz_node/sz.h"
#include <cassert>
#include <netinet/in.h>
#include <sodium.h>
#include <sys/socket.h>
#include <unistd.h>
#include <vector>

static void read_packet_parts(Packet& sent, const Key& session, const uint8_t* body, size_t size) {
    int sockets[2];
    assert(socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, sockets) == 0);
    BufferStore* buffers = new_buffer_store(nullptr);
    assert(buffers);

    Connection conn{};
    conn.fd_ = sockets[1];
    conn.status_ = conn::Status::Live;
    conn.keys_.rx_ = session;
    auto receive = [&] {
        Error error = conn::read_(conn, buffers);
        assert(!is_err(&error));
    };

    auto* prefix = sent.get_prefix_cursor();
    assert(write(sockets[0], prefix, 5) == 5);
    receive();
    assert(conn.rpkt_.prefix_cursor_ == 5 && !conn.rpkt_.buff_);

    size_t rest = Packet::PREFIX_LEN - 5;
    assert(write(sockets[0], prefix + 5, rest) == static_cast<ssize_t>(rest));
    assert(write(sockets[0], sent.buff_->b, 3) == 3);
    receive();
    Vec* pending = conn.rpkt_.buff_;
    assert(pending && conn.rpkt_.body_cursor_ == 3 && !conn.rpkt_.is_done());
    receive(); // A read with nothing available keeps the partial packet.
    assert(conn.rpkt_.buff_ == pending && conn.rpkt_.body_cursor_ == 3);

    assert(write(sockets[0], sent.buff_->b + 3, size - 3) == static_cast<ssize_t>(size - 3));
    receive();
    assert(conn.rpkt_.is_done() && pending->len == size && memcmp(pending->b, body, size) == 0);

    conn.rpkt_.wipe();
    close(sockets[0]);
    Error error = conn::read_(conn, buffers);
    assert(is_err(&error));
    put_buff(buffers, pending);
    close(sockets[1]);
    delete_buffer_store(buffers);
}

static void write_packet_parts(const Key& session) {
    int sockets[2];
    assert(socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, sockets) == 0);
    int send_buffer = 4096;
    assert(setsockopt(sockets[0], SOL_SOCKET, SO_SNDBUF, &send_buffer, sizeof(send_buffer)) == 0);
    BufferStore* buffers = new_buffer_store(nullptr);
    assert(buffers);

    Connection sender{}, receiver{};
    sender.fd_ = sockets[0];
    sender.keys_.tx_ = session;
    receiver.fd_ = sockets[1];
    receiver.status_ = conn::Status::Live;
    receiver.keys_.rx_ = session;

    std::vector<uint8_t> body(Packet::MAX_LEN);
    randombytes_buf(body.data(), body.size());
    Packet& packet = sender.wpkt_;
    packet.buff_ = grab_buff(buffers, body.size());
    assert(packet.buff_ && vec_write(packet.buff_, body.data(), body.size()));
    packet.set_len(body.size());
    packet.set_code(PEER_VOUCHER_OFFER);
    packet.set_too(ACTOR_FS);
    assert(packet.encrypt_body(sender.keys_.tx_) == 0);

    bool complete;
    Error error = conn::write_packet(sender, complete);
    assert(!is_err(&error) && !complete);
    assert(packet.prefix_cursor_ == Packet::PREFIX_LEN);
    uint64_t cursor = packet.body_cursor_;
    assert(cursor > 0 && cursor < body.size());
    error = conn::write_packet(sender, complete);
    assert(!is_err(&error) && !complete && packet.body_cursor_ == cursor);

    while (!complete) {
        error = conn::read_(receiver, buffers);
        assert(!is_err(&error) && !receiver.rpkt_.is_done());
        cursor = packet.body_cursor_;
        error = conn::write_packet(sender, complete);
        assert(!is_err(&error) && packet.body_cursor_ > cursor);
    }
    error = conn::read_(receiver, buffers);
    assert(!is_err(&error) && receiver.rpkt_.is_done());
    assert(receiver.rpkt_.buff_->len == body.size());
    assert(memcmp(receiver.rpkt_.buff_->b, body.data(), body.size()) == 0);

    // A closed peer fails the next send without advancing its cursor or raising SIGPIPE.
    close(sockets[1]);
    packet.prefix_cursor_ = packet.body_cursor_ = 0;
    error = conn::write_packet(sender, complete);
    assert(is_err(&error) && !complete && packet.prefix_cursor_ == 0);

    put_buff(buffers, packet.buff_);
    put_buff(buffers, receiver.rpkt_.buff_);
    close(sockets[0]);
    delete_buffer_store(buffers);
}

static void handshake_over_socket() {
    int sockets[2];
    assert(socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, sockets) == 0);
    SZT* node = new_sz();
    assert(node);
    ActorConfig actor_config = default_actor_config(ACTOR_P2P, 8);
    Actor* actor = new_actor(node, &actor_config);
    assert(actor);

    P2PConfig config{};
    P2P client(actor, &config), server(actor, &config);
    assert(new_keypair(&client.keys_) == 0 && new_keypair(&server.keys_) == 0);
    server.citizens_.map_.emplace(client.keys_.pub, Citizen{});

    Connection outgoing{}, incoming{};
    outgoing.fd_ = sockets[0];
    incoming.fd_ = sockets[1];
    outgoing.status_ = conn::Status::CryptoSyn;
    incoming.status_ = conn::Status::CryptoSynAck;
    outgoing.version_ = 2;
    incoming.version_ = 1;
    outgoing.keys_.remote_auth_ = server.keys_.pub;
    assert(crypto_kx_keypair(outgoing.keys_.session_.pub.b, outgoing.keys_.session_.priv.b) == 0);
    assert(crypto_kx_keypair(incoming.keys_.session_.pub.b, incoming.keys_.session_.priv.b) == 0);
    assert(auth_session_keys(&outgoing.keys_.rx_, &outgoing.keys_.tx_,
                             &client.keys_, &server.keys_.pub, false) == 0);
    for (Connection* conn : {&outgoing, &incoming}) {
        conn->events_ = EPOLLIN | EPOLLET;
        EpollEvent event{.events = conn->events_, .fd = conn->fd_};
        assert(ctl_epoll(actor, &event, EPOLL_CTL_ADD) == 0);
    }

    Error error = conn::syn(outgoing, client);
    assert(!is_err(&error));
    int completed_id;
    error = conn::write_(outgoing, client, completed_id);
    assert(!is_err(&error) && completed_id == -1 && !outgoing.wpkt_.buff_);

    error = server.readable_conn(incoming);
    assert(!is_err(&error) && conn::is_epollout_enabled(incoming));
    error = conn::write_(incoming, server, completed_id);
    assert(!is_err(&error) && completed_id == -1 && !incoming.wpkt_.buff_);
    error = client.readable_conn(outgoing);
    assert(!is_err(&error));

    assert(incoming.status_ == conn::Status::Live && outgoing.status_ == conn::Status::Live);
    assert(incoming.version_ == 1 && outgoing.version_ == 1);
    assert(incoming.keys_.remote_auth_ == client.keys_.pub);
    assert(incoming.keys_.rx_ == outgoing.keys_.tx_ && incoming.keys_.tx_ == outgoing.keys_.rx_);
    uint8_t body[] = {3, 8, 13};
    outgoing.wpkt_.buff_ = grab_buff(client.buffers_, sizeof(body));
    assert(outgoing.wpkt_.buff_ && vec_write(outgoing.wpkt_.buff_, body, sizeof(body)));
    outgoing.wpkt_.set_len(sizeof(body));
    outgoing.wpkt_.set_code(PEER_VOUCHER_OFFER);
    outgoing.wpkt_.set_too(ACTOR_FS);
    assert(outgoing.wpkt_.encrypt_body(outgoing.keys_.tx_) == 0);
    error = conn::write_(outgoing, client, completed_id);
    assert(!is_err(&error) && !outgoing.wpkt_.buff_);
    error = conn::read_(incoming, server.buffers_);
    assert(!is_err(&error) && incoming.rpkt_.is_done());
    assert(incoming.rpkt_.buff_->len == sizeof(body));
    assert(memcmp(incoming.rpkt_.buff_->b, body, sizeof(body)) == 0);
    put_buff(server.buffers_, incoming.rpkt_.buff_);

    close(sockets[0]);
    close(sockets[1]);
    delete_sz(node);
}

static void handshake_over_tcp() {
    constexpr PktCode test_packet_code = 30;
    SZT* client_node = new_sz();
    SZT* server_node = new_sz();
    assert(client_node && server_node);
    ActorConfig actor_config = default_actor_config(ACTOR_P2P, 8);
    Actor* client_actor = new_actor(client_node, &actor_config);
    Actor* server_actor = new_actor(server_node, &actor_config);
    assert(client_actor && server_actor);

    KeyPair client_key, server_key;
    assert(new_keypair(&client_key) == 0 && new_keypair(&server_key) == 0);
    P2PConfig client_config{.ip = "127.0.0.1", .identity = &client_key};
    P2PConfig server_config{.ip = "127.0.0.1", .identity = &server_key};
    {
        P2P client(client_actor, &client_config), server(server_actor, &server_config);
        assert(client.start_server() == 0 && server.start_server() == 0);
        sockaddr_in address{};
        socklen_t size = sizeof(address);
        assert(getsockname(server.listen_fd_, reinterpret_cast<sockaddr*>(&address), &size) == 0);
        Citizen destination{};
        memcpy(destination.ip_v4, "127.0.0.1", sizeof("127.0.0.1"));
        destination.port_ = ntohs(address.sin_port);
        client.citizens_.map_.emplace(server_key.pub, destination);
        server.citizens_.map_.emplace(client_key.pub, Citizen{});

        for (int round = 0; round < 2; ++round) {
            ConnID id;
            assert(!client.connect(server_key.pub, &id) && id == 1);
            Connection& sender = client.connections_[id];
            Connection& receiver = server.connections_[1];
            for (int i = 0; i < 32 && sender.status_ != conn::Status::Live; ++i) {
                assert(client.poll_once(10) && server.poll_once(10));
            }
            assert(sender.status_ == conn::Status::Live && receiver.status_ == conn::Status::Live);
            assert(receiver.keys_.remote_auth_ == client_key.pub);

            uint8_t body[] = {3, 8, 13};
            Vec* original = new_vec(sizeof(body));
            assert(original && vec_write(original, body, sizeof(body)));
            Msg send{.too = ACTOR_FS, .from = ACTOR_FS, .id = 99,
                     .code = test_packet_code, .data = original};
            assert(client.queue_peer_packet(id, send) && !send.data);
            assert(client.poll_once(10) && server.poll_once(10));

            MsgBuffer* free = new_msg_buffer(4);
            MsgBuffer* outgoing = new_msg_buffer(4);
            assert(free && outgoing);
            for (int i = 0; i < 32 && !poll_actor_main_loop(server_actor, free, outgoing); ++i) {
                assert(client.poll_once(10) && server.poll_once(10));
            }
            Msg* message = consume_msg(outgoing);
            assert(message && message->from == ACTOR_P2P && message->too == ACTOR_FS);
            assert(message->code == test_packet_code && message->data->len == sizeof(body));
            assert(memcmp(message->data->b, body, sizeof(body)) == 0);
            put_buff(server.buffers_, message->data);
            message->data = nullptr;
            update_actor_main_loop(server_actor, &free->cursor_, &outgoing->cursor_);
            assert(poll_actor_main_loop(client_actor, free, outgoing));
            message = consume_msg(outgoing);
            assert(message && message->is_wiped && message->too == ACTOR_FS);
            assert(message->code == P2P_SEND_COMPLETE && message->id == 99);
            assert(message->data == original && original->len == 0);
            free_vec(original);
            message->data = nullptr;
            update_actor_main_loop(client_actor, &free->cursor_, &outgoing->cursor_);

            Vec* queued[conn::MAX_PENDING_OUT];
            for (ConnID index = 0; index < conn::MAX_PENDING_OUT; ++index) {
                queued[index] = new_vec(sizeof(body));
                assert(queued[index] && vec_write(queued[index], body, sizeof(body)));
                send.data = queued[index];
                send.id = index;
                assert(client.queue_peer_packet(id, send) && !send.data);
            }
            Vec* rejected = new_vec(sizeof(body));
            assert(rejected && vec_write(rejected, body, sizeof(body)));
            send.data = rejected;
            assert(!client.queue_peer_packet(id, send) && send.data == rejected);
            free_vec(rejected);

            client.remove_socket(id);
            size_t returned = 0;
            for (int attempt = 0; attempt < 32 && returned < conn::MAX_PENDING_OUT; ++attempt) {
                assert(client.poll_once(0));
                poll_actor_main_loop(client_actor, free, outgoing);
                while ((message = consume_msg(outgoing))) {
                    assert(message->is_wiped && message->too == ACTOR_FS);
                    assert(message->code == P2P_SEND_FAILED && message->id == returned);
                    assert(returned < conn::MAX_PENDING_OUT && message->data == queued[returned]);
                    free_vec(message->data);
                    message->data = nullptr;
                    ++returned;
                }
                update_actor_main_loop(client_actor, &free->cursor_, &outgoing->cursor_);
            }
            assert(returned == conn::MAX_PENDING_OUT && sender.direct_packets_.empty());
            delete_msg_buffer(outgoing);
            delete_msg_buffer(free);

            for (int i = 0; i < 32 && receiver.status_ != conn::Status::Dead; ++i) {
                assert(server.poll_once(10));
            }
            assert(sender.status_ == conn::Status::Dead && receiver.status_ == conn::Status::Dead);
            assert(!client.key_to_conn_.contains(server_key.pub));
        }
    }
    delete_sz(server_node);
    delete_sz(client_node);
}

int main() {
    assert(sodium_init() >= 0);
    Key session{}, sender{};
    randombytes_buf(session.b, KEY_SIZE);
    randombytes_buf(sender.b, KEY_SIZE);
    write_packet_parts(session);
    handshake_over_socket();
    handshake_over_tcp();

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
    read_packet_parts(sent, session, body, sizeof(body));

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
