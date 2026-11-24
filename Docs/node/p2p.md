# Peer networking

The peer actor exchanges inbox messages and packages with other nodes.
It owns the TCP sockets, encrypted frames, and per-connection request state.
Storage handles durable queues, permissions, and files.

## Connections and requests

A node trusts configured peer keys and can dial peers with a configured address.
Account routes identify the peer that receives messages for an account.
With no configured route, delivery to an enrolled local account uses an internal socket pair and the same peer handlers.
The handshake derives session keys and verifies that the remote node has the expected identity.
Each connection can carry requests in both directions.

A frame includes a request ID, operation code, and body length.
Once a request starts, its slot holds the handler and state for later frames.
The peer actor uses epoll to read and write frames in pieces while the socket is ready.
Package frames carry up to 1 MiB of body data.

## Delivery

The peer actor pulls queued invitations, replies, and voucher offers from storage.
It can send to several peers per turn and keeps one queued delivery active per peer.
Storage removes an item after a final acknowledgement and defers retryable failures.
The sender's node also removes expired offers locally, even when the destination is unavailable.

When a voucher is admitted, the recipient node can fetch the package from the source peer named in the voucher.
The source's storage actor reads package chunks and the peer actor encrypts them for the connection.
The receiving node verifies and stores the complete package before making the voucher ready for the client.

## References

- [actor.cpp:25](../../node/peer/actor.cpp#L25) starts the peer actor.
- [connection.cpp:198](../../node/peer/connection.cpp#L198) reads and authenticates a frame.
- [pkt.h:24](../../node/peer/pkt.h#L24) defines the frame layout.
- [requests.cpp:93](../../node/peer/requests.cpp#L93) dispatches frames to request handlers.
- [outbox.cpp:27](../../node/peer/outbox.cpp#L27) schedules outgoing deliveries.
- [redemptions.cpp:26](../../node/peer/redemptions.cpp#L26) schedules package fetches.
