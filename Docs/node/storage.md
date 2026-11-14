# Node storage and sharing

FS is supposed to let people share content under explicit permissions.
A node can keep the bytes locally and arrange transfers with remote nodes.
Permissions and vouchers describe the relationships around those transfers.

The storage actor manages stored blobs and the rules for sharing them.
Its polling loop and message dispatch live in storage/actor.cpp and storage/dispatch.cpp.
Blob, permission, and voucher operations receive their storage and buffer dependencies from the dispatcher.
Files are identified by their hashes.
The hash is also used to derive the storage path.
LMDB holds records used by the storage service.

## Local blob requests

The internal RPC route supports GET, PUT, and DELETE for enrolled local accounts.
FS loads a username-to-public-key index and a public-key-to-account index into memory at startup.
The account record currently holds the username. Enrollment writes both indexes in one LMDB transaction.
FS derives the filename from the request label and the owner's public key.
PUT and DELETE require an owner signature.
PUT stages opaque bytes on disk and checks the complete ciphertext hash and size before replacing the stored file.
The loopback HTTP actor accepts GET, PUT, and DELETE request bodies at `POST /social`.
For GET, FS opens the blob and HTTP streams from the file descriptor.
A successful HTTP GET body starts with the GET reply prefix and status zero, followed by the ciphertext hash and a big-endian 64-bit ciphertext size.
The ciphertext follows as a continuous stream.
The FS actor’s chunked GET uses the same header in its first reply and sends raw ciphertext in later replies.
An absent blob returns the shared GET status as the entire response body.
PUT replies carry the shared PUT status directly.
A successful DELETE returns HTTP 204, including when the blob is already absent.
A rejected owner or signature returns HTTP 403.

An account lookup at `POST /social` resolves the username in FS and opens the owner's fixed account-header label.
The response body contains the shared account metadata followed by the encrypted header bytes.
An unknown username or absent account header returns HTTP 404.

In a Linux Debug loopback benchmark, 16 simultaneous PUTs filled all 16 FS sessions and nearly all small GET lookups were rejected.
At eight PUTs, GET lookup p95 was at most 2 ms, with occasional waits of up to 76 ms.
The HTTP health check stayed below 0.4 ms at p95 across all runs.

## Transfers

A session tracks a file transfer.
It records the file, direction, byte count, and related voucher.
Open file handles can be shared by multiple sessions.
Outbound work is queued and sent through actor messages.

## Vouchers

A voucher refers to a file hash and size.
It identifies a sender and recipient and has an expiration time.
It also carries a signature.
The redemption paths use vouchers when arranging file transfers.
Incoming data is hashed as part of checking the transfer.

## Permissions

Permission records identify a giver and recipient.
They carry a public signed CONTACT or FEED kind.
CONTACT has no encrypted body; FEED carries 139 opaque encrypted bytes.
FS advances by the decoded permission length before reading trailing fields, rather than using sizeof(Perm).
Voucher admission checks both registered CONTACT and FEED permissions.
The admission handler is available through the internal P2P actor interface.
Forwarding over live peer connections remains pending.
Older local and remote permission exchange handlers live in legacy_permissions.cpp.

FS works with P2P to reach remote peers.
It sends notifications and errors back through actor messages.

## How sharing fits together

A permission records a grant between a giver and recipient.
A voucher identifies a particular file offered within that relationship.
The voucher handler checks that the permission and voucher agree.
It also checks their signatures and looks up the permission record.

Redeeming a voucher starts the work of obtaining the file.
The session gives later chunks an identity and tracks their progress.
Outbound transfers send chunks through messages rather than one giant buffer.
Incoming transfers accumulate bytes and hashing state until completion.

Local and remote handlers cover opposite sides of the exchange.
The node can act for its local users while communicating with a remote peer.
Shared open file handles avoid opening a separate descriptor for every session.

## References

- [dispatch.cpp:13](../../node/storage/dispatch.cpp#L13) dispatches requests and returns input buffers.
- [blobs.cpp:319](../../node/storage/blobs.cpp#L319) commits staged blob writes.
- [permissions.cpp:23](../../node/storage/permissions.cpp#L23) applies signed registry updates.
- [voucher_outbox.cpp:78](../../node/storage/voucher_outbox.cpp#L78) handles outgoing batches.
- [voucher_admission.cpp:84](../../node/storage/voucher_admission.cpp#L84) checks and saves incoming offers.
- [legacy_vouchers.cpp:215](../../node/storage/legacy_vouchers.cpp#L215) handles remote redemption on the older path.

## TODO

- Align FS requests with the database operations that store their records.
  [node/storage/legacy_vouchers.cpp:111](../../node/storage/legacy_vouchers.cpp#L111)
  [node/db/src/server.cpp:58](../../node/db/src/server.cpp#L58)

- Finish transfer handling so queued sessions advance through all chunks.
  [node/storage/dispatch.cpp:152](../../node/storage/dispatch.cpp#L152)

- The existing FS source notes discuss sequence numbers for permissions.
  [node/storage/note.txt:2](../../node/storage/note.txt#L2)
