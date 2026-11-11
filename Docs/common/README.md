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

[Inbox records](../../common/include/sz_common/inbox.h) are self-contained invitations and replies in expiring account-owned blocks.
Each record begins with kind:u16 and read:u8 (0 unread, 1 read), followed by its complete authorization bytes.
Integers are big-endian; there is no generic record length or native padding.
Permissions are repeated when messages share authorization, so decoding requires no reference lookup.

| Kind | Fields after kind and read | Total bytes |
| --- | --- | --- |
| Invitation = 1 | CONTACT:138, signed invitation:255 | 396 |
| Reply = 2 | CONTACT:138, original invitation:255, returned FEED:309 | 705 |

The returned FEED permission in a reply is content, distinct from the CONTACT permission admitting that reply.
Its parent can belong to the other account's node.
Vouchers use their own inbox, described below.
The inner permission and invitation formats are unchanged.
Their signatures, current registration, identities, expiry, and private routing remain admission/client checks.

marshal_inbox_record() encodes one message into caller-owned storage.
parse_inbox_record() returns its consumed size, zero for incomplete input, or -1 for invalid input.
Success copies fields, so input may be released immediately; incomplete/invalid input leaves output unchanged.
Callers retain incomplete bytes for another call, needing at most INBOX_RECORD_MAX_SIZE (705 bytes).
Node inboxes remain packed bytes, with hashes and locations in the index.
Client pages may own decoded InboxRecord arrays, retaining only explicitly loaded pages.
Codecs allocate nothing and do not verify signatures or decrypt bodies.

hash_inbox_record() hashes "sz/inbox-message" without its terminator, then the kind and complete permission/payload bytes.
It skips the mutable read byte; block placement and expiry are outside the message too.
Thus marking a message read changes neither its identity nor its inner signatures.
New messages start unread; updates require the owning client's signature and fetching alone changes nothing.
Read does not mean that the message's side effects have completed.

A paged fetch returns one consistent block view at a time.
Each 22-byte header contains version:u16=1, id:u64, expires_at:u64 UTC seconds, and payload_size:u32, all big-endian.
marshal_inbox_block_header() writes those fields; parse_inbox_block_header() returns 22, zero for more input, or -1 for invalid input.
Only the fixed header is needed to parse it; exactly payload_size record bytes follow.
Pass record parsing only the bytes remaining in that block; a partial final record is malformed.
Block headers contain no native padding and retain no input pointers.
Header parsing does not allocate the declared payload; readers must enforce their size budgets before accepting it.

The planned node keeps one writable block per account and rolls over when the next complete message will not fit.
Size and retention are configurable; starting suggestions are 64 KiB and 24 hours.
Each distinct new entry sets its block's expiry to admission time plus retention.
Closed blocks receive no new messages; duplicate submissions and flag changes never extend expiry.
An expired block cannot be revived by appending.
Read and unread messages remain until their entire block expires; expiry removes their index entries too.
This does not remove saved posts/packages, revoke permissions, or extend signed voucher/transfer deadlines.
The index maps message hashes to block IDs and offsets, without separate permission entries or reference counters.
Duplicate checks cover all unexpired blocks and preserve the existing read flag.
Block IDs increase monotonically per account and inbox, persist across restarts, start above zero, and are never reused.
The node retains a consistent view for each page fetch; later arrivals and flag changes appear on refresh.
Paged replies emit messages newest first by node admission order, independent of sender timestamps.
Existing account/contact/node quotas still apply, including every repeated authorization copy.

The separate voucher inbox uses the same block header and newest-first cursor scheme.
Its payload contains fixed 732-byte VoucherSubmission packets: CONTACT:138, FEED:309, signed voucher:285.
There is no outer message kind or read flag; a block must contain only complete packets.
marshal_voucher_submission() and parse_voucher_submission() are reused from the outgoing batch format.
The recipient node must validate both permissions, their parent binding, and the signed voucher before admission.
Voucher queues have their own quota; invitations and replies do not compete with automatic deliveries for space.
Client VoucherPage values own decoded arrays sized from the block's exact packet count.
Fetching only decodes structure; authorization, unwrapping, feed changes, and node package-fetch jobs are subsequent steps.

Shared codecs implement these representations only.
Node block storage, rollover, timers, index serialization, and client message handling remain unfinished.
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
parse_request() dispatches account, blob, hash-batch, outgoing voucher-batch, and signed inbox requests.
Blob kinds are get=2, put=3, and delete=4; account remains 1.
Get carries an owner public key and a client-chosen label.
A missing blob returns a six-byte GET reply with version:u16=1, kind:u16=2, status:u16=NOT_FOUND(1).
A blob with an accepted fetch still in progress returns the same reply with PENDING(2).
Both end this lookup before any blob data; NOT_FOUND means neither stored nor pending.
Found blobs keep the existing hash-prefixed chunk format.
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

The [inbox request helpers](../../common/include/sz_common/requests/inbox.h) support INBOX_GET=9, INBOX_SET_READ=10, and VOUCHER_INBOX_GET=11.
Both GET kinds carry owner:32, before_block_id:u64, and signature:64 after the common prefix, totaling 108 bytes.
Their distinct signed kinds select the message or voucher queue; a signature cannot be reused across them.
Zero selects the newest block; otherwise select the newest retained block strictly below that ID, skipping expired gaps.
SET_READ carries owner:32, message_hash:32, read:u8 (0 or 1), and signature:64, totaling 133 bytes.
inbox_request_signing_hash() hashes "sz/inbox-request" without NUL, then the complete canonical request before its signature.
sign_inbox_request() requires the matching owner key; verify_inbox_request_signature() checks the claimed owner's signature.
All three operations are signed, including retrieval; successful parsing alone authorizes nothing.
Node handlers must enforce local account eligibility, owner scope, and transport freshness/replay protection.
These signatures do not establish a fresh transport session or encrypt the returned inbox.

Inbox replies start with version:u16=1, original kind:u16, and status:u16 (OK=0, DENIED=1).
Either GET adds page_size:u64 and has_older:u8 (0 or 1), then one block header and its record bytes.
The complete GET reply header is 15 bytes; has_older reports older blocks present when the view was captured.
No matching block is OK with zero size and has_older=0; DENIED has the same empty fields and no body.
SET_READ returns only the six-byte prefix/status, after durable application.
Repeating a flag update or targeting a message already expired/absent is a successful no-op.
Flag updates neither delete messages nor refresh their block expiry.
marshal_inbox_response() and parse_inbox_response() handle the fixed reply header and check its expected operation.
Page readers must enforce their byte budget and exact declared length while processing chunks.
The shared codecs allocate nothing or retain input pointers.
Client [inbox_get_page](../client/inbox.md) stages decoded messages into loaded pages; node handlers remain unwired.
Client inbox_set_read waits for the SET_READ acknowledgement before changing a loaded message's flag.
Client voucher_inbox_get_page independently stages voucher packets; it has no read-state operation.

[Package-fetch batches](../../common/include/sz_common/requests/package_fetch.h) use FETCH_PACKAGES=12 after saving received feed references.
The recipient asks its own node to ensure packages are stored, using voucher references already held by that node.
Each reference is hash_voucher(), not a package hash or a hash of the complete inbox packet.
Use Request.data.hash_batch, marshal_hash_batch_request(), sign_hash_batch_request(), and parse_request().
This implemented request uses voucher references and reports node storage status.
It is superseded: clients send vouchers out, but never request their redemption.
The agreed client-requested batch operation instead relays remote data through the current node without persisting a copy.
That relay uses owner authorization in a transfer structure and data framing still to be defined.
Automatic voucher redemption will start on the receiving node without a client fetch request.
The current signed wire layout is version:u16=1, kind:u16=12, owner:32, count:u32, count hashes:32 each, signature:64.
Count is 1..64, for at most 2,152 bytes; there is no extra expiry or unwrapped key in this request.
The signature binds the exact canonical prefix/owner/count/hashes, including the operation kind.
The node resolves references only in that verified owner's voucher inbox or retained accepted-job metadata.
Unknown/expired references or failed per-item admission can be denied without preventing other items from succeeding.

The original response stays open until every requested item has reached a terminal result.
It begins with version:u16=1, kind:u16=12, batch status:u16, count:u32, then count item statuses:u16.
All integers are big-endian; the initial header is 10 bytes and the initial snapshot is at most 138 bytes.
BATCH_ACCEPTED=0 returns one result per request hash, in the same order, including repeated references.
Initial results are STORED=0, PENDING=1, and DENIED=2; BATCH_DENIED=1 has zero items and admits no work.
marshal_package_fetch_initial() encodes that frame; parse_package_fetch_initial() also checks the originating request count.
The decoded response owns a fixed, bounded status array; codecs allocate nothing and retain no host pointers.
PENDING confirms durable scheduling of a new or existing job, not completed transfer.
Persist its required authorization/reference before acknowledging so inbox expiry does not erase an accepted job's inputs.
Current authorization and signed expiry still govern transfers; coalesce jobs by recipient owner and package hash.
STORED reuses a complete verified recipient copy without contacting the source again.

Each initially pending index gets exactly one four-byte completion: index:u16, then status:u16.
Indices are zero-based in the original request; completions may arrive in any order on the same response.
The only completion outcomes are STORED=0 and FAILED=3; initially stored or denied items receive no updates.
Repeated references can share one node job but each pending request index receives its own completion.
No subscription, repeated hash/version/kind, or final marker is required.
The largest full response is 394 bytes: a 138-byte initial snapshot and 64 four-byte completions.
marshal_package_fetch_completion() encodes one frame; parse_package_fetch_completion() checks its index is still pending.
The caller assembles complete frames, applies each decoded result to the response array, and finishes when none remain pending.
A batch denial or initial snapshot with no pending entries finishes immediately.
Ending the response while anything is pending is a connection failure; FAILED does not declare permanent package unavailability.
Failure leaves saved feed references available for retry; storing a package may trigger client download/decryption before the rest finish.
Disconnecting stops reporting, while accepted durable node jobs continue.
Lost replies can follow accepted work; repeating references must reuse stored copies or pending jobs.
Client [node_packages_fetch](../client/package.md#fetching-onto-our-node) implements signed sending and streamed item callbacks.
Node jobs and automatic client orchestration remain unwired.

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
