# Shared utilities

Common is meant to give the client and node a shared foundation.
The same key, hash, and message types should mean the same thing on both sides.
Containers and reusable memory support that work without belonging to one service.

Common contains the shared C types and utilities.
Both the node and client use it.
Public headers live under include/sz_common.

### structs

Vectors, hash tables, queues, priority queues, and buffer stores.
These provide the containers used by the other components.

### codec

Shared binary formats and serialization helpers.
Includes keys, hashes, cards, permissions, and vouchers.
[Owner updates](owner.md) add bounded records, signature inputs, and deterministic locators.

Permissions use explicit wire fields, independent of native struct padding.
CONTACT occupies 138 bytes and has no encrypted body; FEED occupies 309 bytes with a public 32-byte parent contact hash and a 139-byte body.
Its fields are giver:32, recipient:32, kind:u16 big-endian, nonce:8, optional FEED contact_hash:32 and encrypted body:139, and signature:64.
PermissionKind distinguishes CONTACT=1 from FEED=2; unknown kinds and truncated records are rejected.
hash_perm() hashes those encoded fields through the encrypted body, excluding the signature itself.
Changing kind or parent therefore changes the registered hash and invalidates the signature.
The FEED parent identifies the CONTACT permission this giver issued to this holder.
Nodes can check that owner-scoped CONTACT hash without reading the encrypted feed IDs.
The shared codec treats the body as opaque; its [client-only encoding and encryption](../client/permissions.md) remain separate from common.
marshal_perm() requires space for the selected kind and returns the bytes written, or zero on failure.
unmarshal_perm() consumes one permission prefix and returns its length, leaving trailing message fields for the caller.
unmarshal_perm() leaves its output unchanged on failure.

Vouchers use a fixed 285-byte signed record.
Its public prefix is version:u16=1, kind:u16=9, sender:32, recipient:32, package_hash:32,
package_size:u64, expires_at:u64, and permission_hash:32.
Both integers are big-endian; size counts package ciphertext bytes and expiry uses UTC seconds.
The prefix is followed by encrypted_key:73 and signature:64.
The encrypted subsection holds only the package key, using a fresh 24-byte stream header and a 17-byte final tag.
Feed IDs remain in the referenced FEED permission's private body.
hash_voucher() hashes "sz/voucher" without its terminator, then the complete record except its signature.
This covers the identities, package hash and size, expiry, permission binding, and encrypted key.
marshal_voucher_prefix() exposes the same public bytes for client encryption's associated data.
marshal_voucher() needs VOUCHER_SIZE bytes; unmarshal_voucher() consumes one bounded prefix and copies its fields.
The codec does not decrypt or verify authorization.
Client [voucher helpers](../client/feed.md#vouchers) wrap and open the package key; delivery remains to be connected.

[Inbox records](../../common/include/sz_common/inbox.h) form a flat sequence of messages and shared permissions.
Each starts with kind:u16 big-endian, without a generic length field or padding.
Messages reference their authorizing permission by hash.
FEED permissions retain their existing signed parent CONTACT hash.

| Kind | Fields after the kind | Total bytes |
| --- | --- | --- |
| Invitation = 1 | CONTACT authorization hash:32, signed invitation:255 | 289 |
| Reply = 2 | CONTACT authorization hash:32, signed invitation:255, delivered FEED hash:32 | 321 |
| Voucher = 3 | Canonical signed voucher, including its FEED permission hash | 287 |
| Permission = 4 | Canonical signed CONTACT or FEED permission | 140 or 311 |

Reply content is a reference to a separate permission record, distinct from the reply's admission permission.
The permission delivered in a reply can have a parent at the other account's node.
References can point forward or outside the returned slice; the codec does not resolve or authorize them.
Voucher records reuse the permission hash already signed inside the voucher, without another copy in the envelope.
The underlying signed permission, invitation, and voucher formats are unchanged.

marshal_inbox_record() encodes one record into caller-owned storage of its kind's size.
parse_inbox_record() returns one record's consumed length, zero for incomplete input, or -1 for invalid/unsupported kinds.
Callers advance their cursor only on success and retain incomplete bytes for another call.
Parsing copies retained fields and leaves output unchanged on incomplete/invalid input.
The codecs perform no allocation or cryptographic verification; admission and handling remain separate.
InboxRecord is a temporary decoded value; its union shares space among mutually exclusive payloads.
Each decoded value reserves the largest payload, so whole inboxes should remain packed encoded bytes.
The retained lookup index contains hashes and offsets rather than arrays of InboxRecord.
INBOX_RECORD_MAX_SIZE is 321 bytes, enough for any encoded record.

hash_inbox_record() supplies the identity for the planned hash-to-offset index.
Permission records use hash_perm(), so references match existing signatures and registration hashes.
Message records hash "sz/inbox-message" without its terminator, followed by the complete encoded record.
That includes admission references and the delivered permission reference in a reply.
Native padding and unused union fields do not affect identity.
Inbox persistence, index serialization, mutation requests, and reference validation remain to be implemented.
The shared [invitation codec](../../common/include/sz_common/invitation.h) exposes signed public fields and opaque encrypted bytes.
Private invitation bodies, encryption, and client-state checks remain in the client.

### crypto

Key generation, signatures, and key encoding helpers.
Uses libsodium.
KeyPair holds a 64-byte Ed25519 signing secret and a 32-byte public key.
ExchangeKeyPair holds the separate 32-byte X25519 keys used for temporary P2P sessions.
Initial P2P exchange converts signing identities using libsodium's conversion functions.

### requests

Shared request and response byte formats for the client and node.
Account requests contain a username; response metadata identifies the encrypted account-header blob.
The node parses requests and marshals metadata without knowing the plaintext account fields.
The client marshals requests and parses metadata before retrieving and decrypting the header.
Every request starts with a big-endian version:u16 and RequestKind identifier:u16.
parse_request() dispatches account, blob, hash-batch, and outgoing voucher-batch headers.
Blob kinds are get=2, put=3, and delete=4; account remains 1.
Get carries an owner public key and a client-chosen label.
A missing blob returns a six-byte GET reply with version:u16=1, kind:u16=2, status:u16=NOT_FOUND(1).
Found blobs keep the existing hash-prefixed chunk format; NOT_FOUND cannot follow partial blob delivery.
Delete adds a signature; put adds a ciphertext hash, nonzero size:u64, and signature.
The size is big-endian and includes the complete encrypted envelope.
Pass the fixed PUT header to parse_request(), then receive exactly that many raw ciphertext bytes.
Host write boundaries do not add headers or change the stored ciphertext.
The six-byte PUT reply contains version:u16, kind:u16, and status:u16.
Status is BLOB_PUT_STORED or BLOB_PUT_REJECTED.
STORED follows exact length/hash verification and completed storage.
Rejection or interruption discards staging and preserves any previous blob.
Client sending and node storage handlers still need to implement this contract.
blob_locator() derives BLAKE3(label || owner).
Deletion signs BLAKE3(label || operation:u16).
Insertion signs BLAKE3(label || operation:u16 || ciphertext_hash).
Operation uses big-endian encoding.
The size field frames transfer; the existing signature continues to bind the whole ciphertext hash.
Parsing validates structure; verify_blob_request_signature() verifies mutation signatures separately.
Get remains unsigned, and upload handlers must still verify the actual ciphertext hash before commit.
Hash-batch kinds register permissions=5, publish vouchers=6, and revoke permissions=7.
Batches carry the owner key, count, hashes, and signature.
Voucher batches add one UTC expiry in seconds for all their hashes.
The signature covers the complete encoded request before the signature itself.
Batch parsing copies hashes into caller-provided storage; signature verification is separate.

[Outgoing voucher batches](../../common/include/sz_common/requests/voucher_batch.h) use QUEUE_VOUCHERS=8.
They submit actual packets to the sender's own node, separate from the older voucher-hash publication request.
The 40-byte header contains version:u16=1, kind:u16=8, owner:32, and count:u32, all integers big-endian.
Follow it with 1 to 64 packets and one 64-byte batch signature.
Each 732-byte packet contains the full CONTACT permission, FEED permission, and signed voucher, in that order.
The maximum signed batch occupies 46,952 bytes; it does not contain package bytes or an unwrapped package key.
marshal_voucher_batch_request() writes the header; marshal_voucher_submission() writes one packet.
Pass only the header to parse_request(), then consume exactly count packets and the batch signature.
parse_voucher_submission() copies one packet and returns 732, zero for incomplete input, or -1 for malformed fields.
It can consume a packet prefix while leaving later packets untouched.
No pointers into host buffers survive parsing, and no whole array of decoded packets is required.

voucher_batch_signing_hash() hashes "sz/voucher-batch" without its terminator, then the complete header and packet bytes.
Its size argument includes the final signature space, which is excluded from the digest.
sign_voucher_batch_request() writes that signature using the matching owner's key.
verify_voucher_batch_request_signature() authenticates the batch without parsing or verifying individual packets.
The sender node must also recognize the signing owner as a registered local account and enforce queue limits.
The recipient's node remains responsible for permission registration, signatures, identities, hash bindings, and expiry.

The six-byte reply reports QUEUED=0, DENIED=1, or OUTBOX_FULL=2.
QUEUED confirms durable storage of the whole batch on the sender's node; it does not promise remote delivery.
Rejection or interruption applies none of the batch, so the client can retry the same sealed bytes.
Already queued exact packets add no storage and do not extend their expiry.
The sender node forwards and retries independently after the client disconnects.
Client [vouchers_queue](../client/feed.md#vouchers) batches a loaded feed's recipients using these formats.
Durable node outbox storage and forwarding remain to be wired.

Feeds, packages, voucher lists, and permission lists do not need separate request types.
The node handles opaque bytes and access rules; the client interprets decrypted contents.
These helpers use caller-owned buffers and do not allocate, send, or change connection state.

Hash-batch acknowledgments carry version, original operation kind, and APPLIED or REJECTED status as three big-endian u16 fields.
APPLIED confirms the complete batch; REJECTED means no changes were applied.

### hash

Hashing helpers backed by BLAKE3.

paths.h defines operation codes used by the node services.
It gives messages a shared vocabulary for requesting work.

Client-only plaintext codecs, including account headers and feed pages, belong in the client.
Common does not run a service loop of its own.
It supplies the building blocks used by the rest of the system.

## Why these types are shared

A hash identifies data across storage, network, and client code.
A key identifies the person or peer associated with that data.
Permissions and vouchers combine those identities with signed records.
Codec helpers provide the byte representations passed between components.

Hashing supports content identity and signature inputs.
Signature helpers let callers sign or check those hashes.
The buffer store lets services borrow and return reusable byte vectors.
The single producer single consumer queue supports communication boundaries.

## References

- [common/include/sz_common/codec.h:24](../../common/include/sz_common/codec.h#L24) begins the hash and key types.
- [common/include/sz_common/requests/requests.h](../../common/include/sz_common/requests/requests.h) declares both sides of account retrieval messages.
- [common/include/sz_common/requests/blob.h](../../common/include/sz_common/requests/blob.h) declares blob locators and mutation signature helpers.
- [common/include/sz_common/codec.h:67](../../common/include/sz_common/codec.h#L67) defines permission kinds and records.
- [Voucher records](../../common/include/sz_common/codec.h) define the canonical fields and codec contracts.
- [common/src/codec/fs.c:53](../../common/src/codec/fs.c#L53) hashes the signed permission fields.
- [common/tests/permissions.c](../../common/tests/permissions.c) checks exact bytes, malformed records, and signed fields.
- [common/src/crypto/crypto.c:26](../../common/src/crypto/crypto.c#L26) signs a hash.
- [common/src/hash/hash.c:17](../../common/src/hash/hash.c#L17) updates a streaming hash.
- [common/include/sz_common/buffers.h:50](../../common/include/sz_common/buffers.h#L50) returns a reusable buffer.
- [common/include/sz_common/queue.h:17](../../common/include/sz_common/queue.h#L17) defines the shared queue state.
