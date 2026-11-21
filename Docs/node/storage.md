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
For GET, FS sends pooled chunks to HTTP and can fill a spare buffer while HTTP sends the current chunk.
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

## Peer transfers and vouchers

A voucher identifies the package hash, byte size, parties, source peer, and expiry.
The receiving node checks the voucher and its permissions before adding it to the pending queue.
The source storage actor reads chunks for the peer connection.
The receiving storage actor stages the stream and verifies its size and hash before making the voucher ready.
The client pulls ready vouchers and acknowledges them after saving the corresponding feed updates.

## Permissions and inboxes

Signed permission batches register or revoke hashes within the account's namespace.
Nodes check the registered CONTACT permission before admitting an inbox message.
Voucher admission also checks the FEED permission and its binding to the CONTACT permission.
Ordinary inbox messages are stored in bounded blocks that the client fetches newest first.

## References

- [dispatch.cpp:12](../../node/storage/dispatch.cpp#L12) dispatches requests and returns input buffers.
- [permissions.cpp:23](../../node/storage/permissions.cpp#L23) applies signed registry updates.
- [outbox.cpp:97](../../node/storage/outbox.cpp#L97) handles outgoing voucher batches.
- [voucher_admission.cpp:122](../../node/storage/voucher_admission.cpp#L122) checks and saves incoming offers.
- [voucher_ready.cpp:142](../../node/storage/voucher_ready.cpp#L142) returns ready vouchers to the client.
