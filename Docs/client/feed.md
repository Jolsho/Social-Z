# Feed pages

A feed page groups post references into one owner-managed record.
The client encrypts it with data_key before storage.
The node only serves the resulting blob.
Client operations support encrypted retrieval and signed page uploads.

## Feed directory

FeedDirectory describes which feeds exist without loading their pages.
Each entry contains its stable feed ID and first/current page numbers for posts and recipients.
Each feed uses its own recipient list of accepted permissions; an empty list delivers to nobody.
Recipient-list storage is a separate format.

The plaintext header is version:u16=1, kind:u16=4, count:u32.
Each entry is feed_id:32 bytes, first_page:u64, current_page:u64, first_recipient:u64, current_recipient:u64.
Integers are big-endian; each entry occupies 64 bytes without struct padding.
Entries are ordered by feed ID bytes and cannot repeat an ID.
Both page ranges are inclusive; neither first page may exceed its current page.
New feeds use [0, 0] for recipients without saving a page yet.

marshal_feed_directory() borrows the input entries.
parse_feed_directory() copies input into owned storage and replaces its destination only on success.
feed_directory_destroy() releases parsed entries.
feed_directory_put() snapshots and encrypts the directory with data_key, then queues a signed blob PUT.
feed_directory_get() retrieves and validates the encrypted directory before replacing its destination.
Both use BLAKE3("sz/feed-directory") within the logged-in owner's namespace.
Transfers are limited to a 64 KiB plaintext directory, matching the small-blob encryption path.
GET/PUT completion follows the existing client response API; failures leave the caller's directory unchanged.
Login loads this directory after unlocking the account header, then creates an empty loaded-page container for each feed.
No feed pages are fetched automatically.
If the directory GET explicitly returns BLOB_GET_NOT_FOUND, login succeeds with no feeds.
Login does not upload an empty directory; creating the first feed saves it.
Transport errors and invalid ciphertext do not count as an absent directory.

## Recipient pages

recipient_page.* defines the plaintext records for one feed's recipients.
Each record holds a recipient public key and the full FEED permissions that person issued to us.
RecipientPage owns an array of records and one flat permission array; record pointers refer into that array.
recipient_page_destroy() frees both allocations and resets the page.

The 48-byte header is version:u16=1, kind:u16=7, page_number:u64, recipient_count:u32, feed_id:32.
Each record is public_key:32, permission_count:u32, then that many canonical 309-byte FEED permissions.
Integers use big-endian encoding.
Empty pages are valid; individual recipient records must contain at least one permission.
Records retain their stored order and may continue for the same recipient on other pages.
The codec imposes no fixed page-size limit and does not merge or split pages.

recipient_page_size() measures a snapshot, and marshal_recipient_page() uses caller-provided storage.
parse_recipient_page() copies the complete input and replaces its destination only after validation succeeds.
It checks lengths, the expected feed ID, FEED kinds, each permission's giver against the record key, and its recipient against our account key.
Signature verification and encrypted source/destination checks belong to invitation acceptance.
These codecs do not establish that a permission is registered or that an invitation was accepted.
See [recipient_page.h](../../client/src/feed/recipient_page.h) for layout and ownership contracts.

recipient_page_get() retrieves one owner-managed page and decrypts it with data_key.
Its label is BLAKE3("sz/recipient-page" || feed_id:32 || page_number:u64 big-endian), excluding NUL.
The shared blob request supplies owner scoping.
Plaintext staging uses the pool first, with heap fallback, reserving once from the declared ciphertext size.
Only a verified whole hash, final tag, requested feed/page, and valid records can replace the destination.
Missing pages report CLIENT_NOT_FOUND; failures and cancellation preserve the previous page.
The caller keeps the destination stable through completion and can release host response bytes after each call.

recipient_page_put() snapshots and encrypts in one allocation, using the same pool-first policy.
The existing uploader takes ownership, so input records may change immediately after return.
PUT uses the normal signed blob protocol and STORED acknowledgement, with optional blob_put_on_complete().
GET and PUT accept at most 64 MiB ciphertext. GET decrypts into staging without caching the ciphertext.
PUT does not install the page or update directory bounds; those belong to the calling operation after acknowledgement.
Login retains recipient ranges without fetching pages automatically.
See [recipient_page_requests.h](../../client/src/feed/recipient_page_requests.h) for the network interface.

recipient_list_get() loads the directory entry's inclusive range into a RecipientList.
Feed owns its loaded list at Feed.recipients; recipient_list_destroy() releases all pages.
The loader copies feed metadata and uses one context for the whole range.
client_poll() starts each GET after the previous host-owned send buffer returns.
The same reader and plaintext allocation are reused, growing only when a later page needs more space.
Decoded pages stay provisional until the entire range validates, then replace the destination together.
Any failure or cancellation preserves the previous list and releases all provisional pages.
Only range [0, 0] treats missing page 0 as an empty list; all other referenced pages must exist.
Each response returns CLIENT_PARSE_DONE independently; the supplied callback reports final completion once.
Keep the destination and callback context alive and serialize list, directory, and collection changes until that callback.
Recipient records stay separate across pages, including continuations for the same peer.
Page rollover and publication integration remain separate work.

recipient_permission_save() persists an already validated FEED permission into a loaded source feed.
The caller must load its complete recipient range first, including confirming an empty [0, 0] range.
Invitation expiry/signatures, current contact binding, and private routing are checked before calling this storage function.
It searches every loaded page for the same canonical permission hash.
A duplicate returns CLIENT_PARSE_DONE with id=0 and no callback or upload; distinct permissions remain allowed.
New permissions go into the current page, extending an existing recipient there or adding a new record.
An earlier page stays unchanged even if that peer already has permissions on it.

Saving builds an owned draft page and uses recipient_page_put() for the encrypted snapshot and signed upload.
Only STORED moves the draft into the live list; rejection or cancellation frees it and preserves live records.
An empty list reserves its first page slot before upload, so installation needs no allocation.
Queued saves return CLIENT_OK and report completion through BlobPutCallback; immediate errors queue no callback.
Input permissions may be released after return; serialize collection, directory, and list changes until completion.
Directory ranges do not change; the current variable-length page grows within the existing upload limit.
Page rollover remains separate work; range loading stays an explicit caller step.
See [recipient_save.h](../../client/src/feed/recipient_save.h) for the save contract.

## Feed invitations

invitation.* defines signed, expiring invitations without a pending-invitation registry.
Public invitation fields, wire encoding, and signature hashing live in common's invitation codec.
The client retains private body encryption, decryption, and operation validation.
The sender, intended recipient, and UTC expires_at timestamp are public and signed.
Nodes can discard expired invitations without decrypting their private fields.
The source feed ID and current contact relationship hash are encrypted with a supplied shared peer key.
The contact hash is the CONTACT permission the invitation sender issued to this recipient.

The fixed 255-byte wire record is version:u16=1, kind:u16=8, sender:32, recipient:32, nonce:8, expires_at:u64, encrypted_data:107, signature:64.
Expiry is big-endian at byte offset 76; encrypted data begins at offset 84.
The private body is version:u16=1, source_feed_id:32, contact_hash:32.
A 24-byte secretstream header and 17-byte final tag bring the encrypted body to 107 bytes.

create_feed_invitation() takes the private fields, an explicit expiry, and a shared key.
It creates fresh nonce/stream headers, encrypts, and signs without saving anything.
hash_feed_invitation() hashes "sz/feed-invitation" without NUL, the 84-byte public prefix, and encrypted data, excluding the signature.
The same domain and prefix are authenticated as encryption additional data, including expiry.
open_feed_invitation() checks expected identities, expiry, signature, and authenticated decryption.
Callers supply current UTC seconds; now >= expires_at is FEED_INVITATION_DENIED, without a grace period.
FEED_INVITATION_ERROR reports malformed input, invalid signatures, or ciphertext failures.
No default lifetime is hardcoded in these helpers; the issuing operation chooses a short deadline.
The marshal/parse helpers copy one complete record and do not verify or decrypt it.

feed_invitation_prepare() is Alice's client-side entry point for a chosen source feed and contact.
It requires both to exist, derives her transmit key, and binds the body to her currently issued CONTACT hash for that peer.
The caller supplies current UTC seconds and a future expiry; an elapsed deadline or missing feed/contact returns CLIENT_DENIED.
Invalid input or crypto returns CLIENT_ERR; failed preparation leaves output unchanged.
The result is caller-owned and may be marshaled for delivery without saving pending-invitation state or registering an invitation hash.
Preparation submits no requests and creates no operation context.
Alice's invitation and Bob's reply preparation live together in [invitation_prepare.h](../../client/src/feed/invitation_prepare.h).

create_feed_invitation_reply() opens Alice's unexpired invitation and creates Bob's signed FEED permission.
Bob chooses the destination; its encrypted body binds source, destination, and invitation hash.
The public parent is the CONTACT hash Bob issued to Alice, signed and authenticated with that body.
Use Bob's receive key for the invitation and transmit key for the permission.
Register the permission hash before sending the unchanged invitation followed by the existing 309-byte permission.

feed_invitation_reply_prepare() is Bob's client-side entry point after choosing a destination feed.
It requires Alice to be a current contact and the chosen destination feed to exist locally.
It derives Bob's receive/transmit keys and opens Alice's invitation once.
The invitation's private CONTACT hash must match the full CONTACT permission Alice currently gave Bob.
The returned FEED permission uses Bob's currently issued CONTACT hash as its parent.
A fresh relationship, missing contact/feed, or expired invitation returns CLIENT_DENIED.
Invalid input, signatures, or ciphertext return CLIENT_ERR; failed preparation leaves output unchanged.
Preparation allocates no operation state, queues no request, and retains no inputs.
Pass the prepared permission to feed_permission_register() below.
For a registration retry, reuse that exact permission instead of preparing another nonce/hash.

feed_permission_register() saves our issued FEED hash in the peer's contact, then registers it with the node.
Pass a zeroed, caller-owned FeedPermissionRegistration and the permission already created for a validated invitation.
The registration state keeps only the hash, active request, save stage, and completion callback.
The caller retains the full permission and invitation for the eventual reply.
The operation verifies the permission's kind, our signing identity/signature, and the existing recipient contact.
Invitation validation, current contact binding, and destination selection happen before this storage operation.

First, contact_save() stages the additional hash and uploads that contact's page.
Only its STORED reply installs the contact draft and queues permissions_update().
The final callback reports CLIENT_PARSE_DONE only after the node acknowledges registration.
Use registration.request to cancel whichever step is currently active; it becomes zero before the final callback.
A rejected or cancelled contact save preserves the old contact and never registers the hash.
A failed or uncertain registration keeps the saved hash for retry or revocation.
Retry with the unchanged permission; finding its hash in the contact skips the page PUT.
Distinct permissions retain distinct hashes, even for the same peer and invitation.
Serialize contact-page writes and relationship/membership changes through completion.
Recheck invitation expiry before sending the reply; registration itself does not send it.
The full reply is not persisted by this operation; after restart an unused saved hash remains revocable.
See [permission_register.h](../../client/src/feed/permission_register.h) for ownership and completion rules.

Alice passes that returned invitation directly to open_feed_invitation_reply(), using her own public key and original transmit key.
The helper verifies Alice's signature and reopens it; a retained original or saved pending entry is unnecessary.
Bob's permission must also have the correct identities, valid signature, authenticated body, source, and invitation hash.
Only then does the helper return the invitation's authenticated private fields and Bob's selected destination.
The caller can use that source feed ID to select the recipient range to load.
A Bob-signed reply alone cannot authorize an invitation Alice never signed.

Repeated replies and multiple distinct permissions for one invitation are allowed.
Alice handles duplicate permission records through recipient-list updates; invitations need no acceptance receipts or single-use tracking.
Shared inbox records prefix invitations and replies with an InboxKind enum and a CONTACT authorization hash.
The inbox reply stores its delivered FEED permission as a hash reference to a separate permission record.
Resolve that record before calling open_feed_invitation_reply() or feed_invitation_accept().
Voucher records use the same inbox under kind 3; transport and handling remain to be connected.
There is no individual invitation cancellation before expiry; removing its feed or changing its contact relationship invalidates acceptance.
Callers check current contact/feed existence and recheck expiry before acceptance writes; no special near-deadline handling is implemented.
Invitation expiry does not become an expiry on an already stored FEED permission.
Helpers allocate nothing, retain no pointers, and preserve outputs on denial or error.
Invitation transport remains separate work; reply preparation and registration use the flow above.
See [invitation.h](../../client/src/feed/invitation.h) for the private client interface.

feed_invitation_accept() in recipient_save.* connects reply validation to recipient storage.
Load the source feed's complete recipient range with recipient_list_get() first.
Its completion callback can call feed_invitation_accept() with fresh UTC seconds.
Acceptance derives Alice's transmit/receive keys, validates the returned invitation and permission,
then checks that the source feed exists and the invitation's CONTACT hash still matches Bob's contact.
CLIENT_DENIED reports expiry, a missing source/contact, or a changed contact relationship.
CLIENT_ERR reports invalid input/crypto or inability to stage the save.
Validation and queuing happen in one call; no outer acceptance context or pending registry is allocated.
A duplicate returns CLIENT_PARSE_DONE immediately without a callback.
Otherwise CLIENT_OK queues the existing page save; its callback reports acknowledgement or failure.
A failed upload leaves live recipients unchanged; retry acceptance with fresh time if still unexpired.
Expiry is checked when queuing the save; an accepted upload need not finish before the deadline.
Keep collection/contact/recipient edits serialized through the save callback.

## Vouchers

The private client helpers are [voucher.h](../../client/src/feed/voucher.h) and voucher.c.
Fill a Voucher with recipient, package ciphertext hash and size, expiry, and the selected FEED permission hash.
seal_voucher() fills the sender, wraps the existing package key, then signs the completed voucher.
Supply the sender's key pair, package key, and peer transmit key.
The caller supplies permissions already validated at admission and chooses expiry before sealing.
Each call uses a fresh stream header; the package bytes and their key stay unchanged.
The encrypted subsection contains only the 32-byte package key.
Its additional data is "sz/voucher" without its terminator, followed by the canonical public voucher prefix.
Changing public fields requires wrapping and signing again.

open_voucher() takes expected sender and recipient keys and the matching receive key.
It checks identities, signature, and key authentication before returning the package key.
The signed expiry limits node redemption; it does not prevent opening a completed delivery later.
VOUCHER_ERROR means invalid input, signature, or ciphertext.
Both functions reject zero package size and leave outputs unchanged on failure.
They allocate nothing, retain no pointers, and clear temporary key material.
Permission registration, current contact-parent validity, and private feed routing remain caller checks.

[voucher_prepare_post()](../../client/src/feed/voucher_receive.h) connects a decoded ready packet to current client state.
It matches our issued CONTACT hash, the FEED parent and saved hash, and the voucher's permission hash.
Both permission signatures are verified; hashes alone exclude those signatures.
Our transmit key decrypts the returned FEED body; our receive key opens the sender's voucher.
The destination must exist in our feed collection, but its pages need not be loaded.
Success returns that feed ID and a packed entry with the originator, package hash, package key, and local package label.
Failure leaves both outputs unchanged; stale authorization and packages above the client size limit are denied.
Completed vouchers have separate ready-list retention, so preparation does not check the redemption deadline again.
Local permission hashes do not prove node registration; node admission still enforces its registry.
The ready-page pass groups prepared references by feed and saves them one changed page at a time. [Ready-page processing](inbox.md#processing-one-ready-page)

After post_publish succeeds, load the feed's complete recipient range with recipient_list_get.
Then call [vouchers_queue()](../../client/src/feed/voucher_queue.h) with that feed ID, the saved post entry,
the package's ciphertext size, and a caller-chosen future UTC expiry.
This is a separate operation; failure does not undo the saved post or upload its package again.
The operation copies the post's label, hash, and key. It borrows the loaded recipient list and contacts.
Keep contact, collection, and recipient edits serialized until completion or until abandoning a failed operation.

One caller-owned VoucherQueue holds the recipient cursor, current shared key, signed batch, and completion callback.
Polling visits each recipient permission and calls seal_voucher directly, without rechecking signatures or decrypting bodies.
The contact lookup supplies the full CONTACT permission required for delivery.
The transmit key is reused while processing consecutive permissions for that recipient, including across batch boundaries.
Each batch holds at most 64 packets, followed by one owner signature covering the entire encoded batch.
The same network context submits batches sequentially through the existing begin/write/end hooks.
It waits for QUEUED and the previous send-buffer return before preparing the next batch.
Split six-byte replies are accumulated in operation state; response slices remain borrowed only during parsing.

QUEUED confirms storage on our own node, which will handle forwarding; it does not confirm remote delivery.
The queued counter advances only on acknowledgement.
Failure/cancellation keeps the current signed batch for vouchers_queue_retry; earlier acknowledged batches are skipped.
CLIENT_DENIED and CLIENT_OUTBOX_FULL distinguish explicit rejection from transport/preparation errors.
An empty list completes on polling without sending a request.
The pooled batch snapshot is separate from the host's send copy so failed bytes survive asynchronous buffer return.
At most two pool buffers are needed, about 128 KiB total, independent of recipient count; no package contents are loaded.
After an attempt's callback, vouchers_queue_destroy wipes retained keys and releases the snapshot.
Successful completion already wipes keys and releases the snapshot before calling back.
Node outbox storage/forwarding and application orchestration of these calls remain unfinished.

## Saving received posts

[feed_post_save()](../../client/src/feed/feed_post_save.h) saves an already verified destination feed ID and packed post.
The caller keeps one zeroed FeedPostSave stable through attempts and retries.
It copies the input post, so the source voucher page can be released after starting.
One request context points directly to this state through loading and saving.
Serialize collection, directory, and feed edits until success or until abandoning the operation.

The first poll finds the current page or fetches it with the account's data key.
A fetched page must match the feed ID/page number and pass encryption and whole-ciphertext hash checks.
An explicit missing page reports CLIENT_NOT_FOUND; it is not silently replaced with an empty page.
A pending page reports CLIENT_PENDING and preserves the live feed; retry loading later.
Staging stays outside the live feed until the save succeeds.
Check the package label on the current page. For a received post, that label is the voucher digest.
A duplicate succeeds with save.duplicate=true and sends no PUT, even when the page is full.
Its existing package key is preserved; the incoming copy cannot replace it.
Two vouchers for identical ciphertext have separate labels and can both be saved.

Otherwise clone the current page and append, or start the next numbered page when full.
Rollover uploads a directory snapshot first, then the new page; other appends only upload the changed page.
Only the final acknowledgement installs the staged page and advances local metadata.
The encrypted reader and byte uploader are reused; no additional host API or package transfer is introduced.
Pooled bytes hold plaintext while loading, then the encrypted page snapshot for upload/retry.
Typed FeedPage post storage follows the existing page allocator.

CLIENT_OK queues work; the callback reports CLIENT_PARSE_DONE, CLIENT_ERR, CLIENT_NOT_FOUND, or CLIENT_PENDING.
feed_post_save_retry resumes the first unacknowledged phase with the exact staged bytes once writes have begun.
Cancellation or failure preserves live posts; an acknowledged directory is not resent when retrying its page.
Cleanup clears temporary reader keys; success releases staging before callback, and failures retain it for retry.
feed_post_save_destroy wipes retained data after an attempt; host-held outgoing copies remain valid until returned.
Successful duplicates and new saves can both acknowledge their ready voucher once that operation is implemented.
The node has already stored the package before making its voucher ready.

## Creating a feed

feed_create() starts with a zeroed, caller-owned FeedCreation.
It generates one random feed ID and prepares an empty page 0.
The client first uploads a directory snapshot containing its entry, then uploads the encrypted page.
The new feed remains owned by FeedCreation until both uploads are acknowledged.
Only then does it join the live collection with its empty page 0.
Existing feeds and their loaded pages are preserved.
New feeds start with no recipients; invitations and recipient-list population remain separate work.

One networking context points directly to FeedCreation through both PUTs.
Its sender uses the existing blob uploader for bytes; no extra host hooks are needed.
Failure or cancellation retains staging for feed_create_retry().
Failure or cancellation leaves live membership unchanged.
Retries preserve the feed ID, labels, ciphertext, and the first unacknowledged phase.
feed_create_destroy() releases staging once no attempt is active.
Retry state is currently in memory and does not survive restart.
The saved directory preserves the feed ID across restart, even when its page upload never completes.
A missing page can be repaired later after an explicit unavailable response; that repair remains to be implemented.
The caller serializes directory changes and operations borrowing Feed pointers through completion or retry.
Collection capacity is reserved before queuing, so the final local installation cannot allocate.

## Layout

The plaintext begins with a 56-byte header.
All integers use big-endian byte order.

| Field | Bytes |
| --- | --- |
| Version, currently 1 | 2 |
| Record kind, feed page is 3 | 2 |
| Page index | 8 |
| Post count | 4 |
| Feed identity | 32 |
| Next post number | 8 |

Fixed-size metadata entries follow directly after the header.
Each entry occupies 136 bytes.

| Post field | Bytes |
| --- | --- |
| Originator public key | 32 |
| Encrypted package hash | 32 |
| Package decryption key | 32 |
| Post number | 8 |
| Package label in this account | 32 |

Each feed starts at post number zero. The next number persists alongside the entries and carries over when a page fills.

Creation time and blob count come from the encrypted package header when it is loaded.
Feed references can therefore be saved before downloading the package, without placeholder metadata.
The package hash identifies one opaque encrypted package.
Its internal content layout is a separate design step.
A recipient obtains its key from the voucher and retains it in their encrypted feed metadata.
The feed is protected by that user's data_key.
The package keeps its original package key and need not be rebuilt for private storage or delivery.

There are no empty slots or fixed post-count policy.
The plaintext page is limited to 64 KiB, including its header.
That fits 481 complete entries.
The development layout changed directly; its version remains 1 because the project is not deployed.

## Page labels

feed_page_label() hashes the bytes "sz/feed-page", the 32-byte feed identity, then the page number as a big-endian u64.
This keeps the same numbered page in different feeds under separate labels.
The client obtains feed identities from its loaded directory.
The prefix excludes its string terminator.
The shared blob locator combines this label with the owner key, keeping users' pages separate.
Retrieval, page upload, and post publication all derive labels internally.
The encrypted page header also includes its feed ID; parsing rejects a valid page from another feed.
The directory stores first/current page numbers for each feed.
Feed page bounds belong to the directory; the account header contains no feed indices.
Updating a page preserves its label even though its ciphertext and ciphertext hash change.
Package labels remain their complete ciphertext hashes.

## Ownership and paging

FeedPage owns one packed post allocation, size and capacity in posts, and a page_number.
Post lookup uses the fixed POST_SIZE stride, without a separate index allocation.
Storage, plaintext encoding, requests, and publication live together in client/src/feed/.
feed_page.* owns page storage; feed_page_codec.* handles its byte format.
feed_page_requests.* retrieves and uploads pages; post_publish.* coordinates publication.
Parsing copies the borrowed bytes into owned storage.
PostView contains only byte arrays, so entries need no integer conversion during marshaling or parsing.
Replaced and destroyed packed data is wiped before freeing it, including the package keys.
Malformed input or allocation failure leaves the old page unchanged.
An explicit GET miss returns CLIENT_NOT_FOUND and also preserves any loaded page.
CLIENT_PENDING also preserves loaded pages and never creates an empty replacement.
Either terminal status after blob delivery begins is invalid.
The destination must be zero-initialized or initialized with feed_page_init().
Initialize a fresh page and release it with feed_page_destroy().
Appending copies native packed posts into the page.
If a valid batch cannot fit, append returns FEED_PAGE_FULL without changing the page.
Publishing can then create a new page with the next index and append the new post there.
The codec itself does not advance indices or update the account header.

feed_page_put() snapshots the page into a pooled buffer and encrypts it in place.
It queues a signed blob PUT under a label derived from the page number.
The caller may change or destroy the page after queuing.
blob_put_plaintext() shares encryption, hashing, and buffer ownership for small blobs.
Upload cleanup wipes and returns its owned source buffer on success, failure, or cancellation.
Host-held outgoing copies remain valid until their buffers are returned.
The response parser reports storage acknowledgement through CLIENT_PARSE_DONE or CLIENT_ERR.
Feed pages fit one encrypted chunk; large packages use file-backed preparation and upload.

## Publication

post_publish() takes a prepared package file, a feed ID, and one packed post entry.
It stages an append to the selected feed's latest loaded page without changing live posts.
The client hashes `sz/post-package` without its terminator, the feed ID, and the eight-byte big-endian post number to derive the package label.
It saves the label in the feed entry and uses it for the package PUT and outgoing vouchers.
For an existing page, upload the changed page before its referenced package.
The changed page remains staged until every upload is acknowledged.
A full page starts the next numbered page with just the new post.
On rollover, save the directory's new current page number first, then the new page, then the package.
After the final acknowledgement, move the staged page into the live feed and advance its directory entry.
Until then, readers continue using the previous live page and directory metadata.
Failure or cancellation leaves that live state untouched and retains staging for explicit retry.
Package preparation retains only temporary ciphertext; publication does not require cached plaintext.
Opening the package later uses normal cache-or-network retrieval.
Local feed capacity is reserved before queuing so final installation needs no allocation.
The caller serializes collection, directory, and feed changes while publication or retry is pending.
The staged page number derives the same feed label across attempts.

One network context points directly to the caller-owned PostPublication for the entire attempt.
Its sender, response parser, and cleanup share that publication state; there is no nested BlobUpload.
Each acknowledgement selects the next signed PUT on the same context ID.
The next request begins on a later poll, after the previous outgoing buffer is returned.
Publication and standalone blob PUT share blob_upload_write_next() for byte sending only.
That function does not allocate operation state or install callbacks.

Failure retains unacknowledged staging and exact ciphertext for post_publish_retry().
Keep the client running through publication and subsequent voucher queuing; avoid intentional disconnects before acknowledgement.
Connection failures can be retried while this state remains alive; client-restart recovery is deferred.
An acknowledged directory or page is not uploaded again when a later step needs retrying.
Package retries restart from byte zero.
A later explicit package-unavailable response allows removal of a dangling post reference; transport errors do not.
The directory snapshot retains its exact encrypted bytes across retries.
Lost replies can follow successful remote writes, so retries preserve hashes, signatures, and bytes.
Cancellation waits for any borrowed file read to return before the attempt's callback.
No failure or cancellation deletes remote data.
post_publish_destroy() wipes retained staging after an attempt ends.
The prepared package file remains owned by the caller, who eventually closes it.
A full page numbered UINT64_MAX cannot advance and returns CLIENT_ERR before queuing.

## Feed manager

Feed owns a vector of loaded FeedPage values, size and capacity, and current_page_number.
Loaded page numbers need not match their vector positions.
The client owns a FeedCollection: its directory metadata and an array of Feed values at corresponding indices.
feed_collection_find() selects a feed by its stable ID.
Replacing a collection invalidates borrowed Feed pointers and requires that no operations use them.
Shutdown releases the directory, every feed, and their loaded pages.
feed_get_current_page() and feed_next_page() are declarations only.
Their pending-load behavior is still undecided.
They may initiate client requests or queue tasks for the networker.
Callers must not use them until that contract is defined and implemented.
Page views will be borrowed and may move when the vector grows.

## References

- [client/src/feed/feed_directory.h](../../client/src/feed/feed_directory.h) defines directory metadata and its codec contract.
- [client/src/feed/feed_directory_requests.c](../../client/src/feed/feed_directory_requests.c) loads and saves its encrypted blob.
- [client/src/feed/feed_create.h](../../client/src/feed/feed_create.h) defines feed creation, retry, and ownership.
- [client/src/feed/feed.h](../../client/src/feed/feed.h) outlines feed ownership and future navigation.
- [client/src/feed/feed_page.h](../../client/src/feed/feed_page.h) defines the page and ownership contract.
- [client/src/feed/feed_page.c](../../client/src/feed/feed_page.c) enforces page limits and owns page lifecycle.
- [client/src/feed/feed_page_codec.c](../../client/src/feed/feed_page_codec.c) marshals and parses plaintext pages.
- [client/src/feed/feed_page_requests.c](../../client/src/feed/feed_page_requests.c) retrieves and uploads encrypted pages.
- [client/src/feed/post_publish.h](../../client/src/feed/post_publish.h) defines publication, retry, and ownership.
- [client/tests/feed_page.c](../../client/tests/feed_page.c) checks the format and failure paths.

## TODO

- Define feed navigation and user-facing loading behavior.
