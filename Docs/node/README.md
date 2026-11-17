# Node

The node is supposed to let a computer participate in a community's network.
It provides local storage and exchanges data with other participants.
Its services are intended to cooperate without becoming one large processing loop.

The node is the backend of Social-Z.
It is written in C and C++.
It can be built as the sz_node library or the socialz executable.
The event handling code currently uses Linux epoll.

The node is divided into actors.
Each actor has queues for incoming and outgoing messages.
The central loop routes messages between them.
The services can poll their own events and run on separate threads.

## Components

### [p2p](p2p.md)

TCP connections and encrypted communication with peers.

### [storage](storage.md)

Local accounts, blob storage, the permission registry, and voucher queues.
The storage actor dispatches messages to operations in the same directory.

### http

Loopback HTTP entry point for account and blob operations, permission updates, and voucher submissions.

### [database](database.md)

Structured records and database request handling.

### ledger

The existing ledger code contains state trees and commitment proofs.
The [ledger notes](../../Notes/node/ledger.txt) describe its planned rewrite.

### [Runtime, utilities, and logging](actors.md)

Actor interfaces, message routing, shared helpers, and logging.

## Starting the node

`main.cpp` starts storage and the peer actor. A build with `-DHTTP=ON` also starts the
HTTP actor when the config includes `http_port`. Embedding programs can start these
actors separately through `start_fs`, `start_peer`, and `start_http`.

```ini
data_dir = /path/to/node-data
http_port = 8080
peer_bind = 127.0.0.1
peer_port = 9000
redemptions_per_batch = 4
peer = <peer-key-hex> 127.0.0.1 9001
account_peer = <account-key-hex> <peer-key-hex>
```

Repeat `peer` and `account_peer` for each static route. A `peer` entry with only the
key trusts incoming connections from that peer. Peer bind defaults to loopback, and
port zero lets the OS choose an available port. The redemption batch size is 1–8
and defaults to four.

Ordinary inbox quotas can be set in the node config or in `FSConfig.inbox_limits`
when embedding the node.

| Config key | Default |
| --- | --- |
| `inbox_contact_bytes` | 1 MiB |
| `inbox_account_bytes` | 16 MiB |
| `inbox_total_bytes` | 64 MiB |
| `inbox_contact_messages` | 4,096 |

The byte quotas cover encoded records and their index entries. Account and node
quotas also cover block headers and expiry entries. The standalone node's
shared LMDB has a separate 128 MiB map limit. Expiry releases inbox quota in
bounded batches.

## How the services cooperate

P2P deals with the remote connection and packet handling.
FS deals with content transfers and permission checks.
DB deals with structured records and queries.
LOG receives diagnostic messages from those services.
The ledger is intended to manage shared economic state.

A service sends a message when it needs another service to do work.
The central router transfers that message to the destination actor.
Replies can use the connection ID to identify the original exchange.

## References

- [node/main.cpp:22](../../node/main.cpp#L22) creates the runtime and starts service threads.
- [node/runtime/sz.c:100](../../node/runtime/sz.c#L100) registers an actor with the runtime.
- [node/runtime/sz.c:122](../../node/runtime/sz.c#L122) runs the central message router.
- [node/include/sz_node/actor.h:54](../../node/include/sz_node/actor.h#L54) lists actor identities.
- [node/include/sz_node/msgT.h:24](../../node/include/sz_node/msgT.h#L24) defines the message envelope.

## TODO

- Complete actor registration and startup for the chosen runtime.
  [node/main.cpp:51](../../node/main.cpp#L51)

- Connect the ledger actor to its processing loop.
  [node/main.cpp:26](../../node/main.cpp#L26)

- Align request formats across the services and proxy.
