# Contacts

Contacts are an account-wide list for choosing people to invite.
They are separate from each feed's recipient list.
A contact contains their public key, the CONTACT permission they gave us, the hash of our CONTACT permission to them, our issued FEED hashes, and a local display name.
Full FEED permissions received belong in feed recipient lists.

## Storage and lookup

ContactList owns a flat array sorted by public key.
Each Contact owns its name and issued feed hash array.
Its in-memory page_number comes from the page header and stays with it when the array is sorted.
Individual encoded contact entries do not repeat the page number.
Destroying the list releases those allocations.
Lookup results borrow the list and must not survive an append that reallocates or sorts it.

Public-key lookup uses binary search.
Name lookup scans for a literal, case-sensitive UTF-8 substring and returns its index.
Pass the previous match's index plus one to continue searching.
Case folding and language-specific search are not implemented.
Names may be empty or duplicated and are limited to 64 UTF-8 bytes without embedded NULs.
Stored names contain only their actual bytes; decoded names have an extra NUL terminator for local use.

## Plaintext pages

contact_page_codec.* handles plaintext, without fetching, encryption, or signature verification.
The page header is version:u16=1, kind:u16=5, page_number:u64, count:u32.
Integers use big-endian encoding.
Each entry contains key:32, received CONTACT permission:138, issued CONTACT hash:32, issued FEED count:u32, issued FEED hashes, name_length:u8, and name bytes.
That costs 207 bytes plus the name and 32 bytes per issued FEED hash.
Pages have variable byte lengths and can grow when a contact changes.
The codec imposes no fixed 64 KiB page limit.

marshal_contact_page() selects every contact belonging to the requested page, regardless of array position.
The caller provides enough output capacity; insufficient capacity leaves the buffer unchanged.
An optional replacement entry lets the serializer build a changed page without editing the source list.
If that key is absent from the page, encoding appends it as a new entry.
Page assignment, splitting, merging, and upload remain outside the codec.
parse_contact_page() appends one page to the loaded list and sorts the combined contacts.
It rejects malformed lengths, invalid UTF-8, duplicate keys, and received grants with the wrong giver, recipient, or kind.
Failed parsing leaves the existing list unchanged.
Successful parsing copies the input; the caller may immediately release its page buffer.

## Retrieval

contact_page_get() requests the logged-in owner's numbered page under BLAKE3("sz/contact-page" || page_number:u64 big-endian).
The label excludes the string terminator; owner scoping is supplied by the existing blob request.
The response uses existing blob hash verification and incremental decryption with data_key.
Plaintext staging reserves once from the declared ciphertext size, using the pool first and heap fallback when needed.
It does not repeatedly resize and copy the accumulated page.
The existing ciphertext cache budget still bounds the download.
Only after hash and final-tag verification does the operation check the requested page number and append parsed contacts.
Failed, canceled, malformed, or missing responses leave the destination list unchanged.
A missing page reports CLIENT_NOT_FOUND; it is not silently treated as an empty list.
A pending lookup reports CLIENT_PENDING and preserves the destination list for a later retry.
The caller keeps the destination list alive until completion and can release the host response bytes after each parser call.
Decoded names and hashes remain owned by the destination list after the request finishes.

Client owns the loaded ContactList.
Login loads the inclusive first_contact_page/current_contact_page range after staging the feed directory.
Only [0, 0] accepts missing page 0 as an empty list; all other referenced pages must exist.
Contacts stay provisional until the whole login succeeds, and client destruction releases them.
Node-side permission registry handling, peer-message delivery, and contact revocation remain separate integration work.

## Saving

contact_page_put() snapshots only the contacts assigned to the selected page.
contact_page_size() provides the exact plaintext size before allocation.
The snapshot reserves envelope and chunk framing space and encrypts in place with data_key.
One allocation holds the snapshot; use an available pooled buffer when it fits, otherwise heap storage.
There is no second whole-page ciphertext allocation.
The existing blob uploader takes ownership and submits a signed PUT under the same page label.
The caller may change its list after queuing; saving never changes the live contacts.
The current blob uploader accepts at most 64 MiB of ciphertext, including contact pages.
Completion uses the existing blob PUT response handler and optional blob_put_on_complete() callback.
Success reports CLIENT_PARSE_DONE after STORED; failure/cancellation releases the snapshot and reports CLIENT_ERR.
The caller retains its contact list for retry; retrying makes a fresh encrypted snapshot.

contact_save() persists a separate draft and installs it only after STORED.
Existing contacts retain their page; new contacts use current_contact_page.
Adding reserves an array slot before upload and inserts the contact in public-key order after success.
Reserving can move the array, so previously borrowed Contact pointers must be reacquired.
Edit draft strings and hash arrays independently of the live contact's owned storage.
Saving copies the draft before returning, so the caller may release its draft buffers immediately.
Page encoding substitutes that copy while serializing, without changing the live list.
Success replaces the live entry before invoking the supplied completion callback.
Rejection or cancellation discards the copy and leaves the live contact unchanged.
Immediate errors queue no callback; later completion uses the callback supplied to contact_save().
Serialize saves and other edits to the same page until completion; concurrent replacement ordering is not implemented.
Serialize all list membership changes while a new contact save is pending.

## Removing a contact

[contact_remove()](../../client/src/contacts/contact_remove.h) takes a peer key and zeroed caller-owned ContactRemoval.
It revokes our issued CONTACT hash first, then our issued FEED hashes in batches that fit the networking pool.
The contact and its revocation hashes stay available until removal finishes.

The operation reloads each feed's complete recipient-page range, one feed at a time.
It linearly removes that peer from every page, compacts the existing typed arrays, and saves only changed pages.
Only an acknowledged cleaned range replaces the corresponding live recipient list.
An emptied page keeps its number and directory range; a missing new [0, 0] list remains empty.
Finally it saves the contact page without the peer and removes the live contact after STORED.
Other contacts on that page remain intact; an empty contact page is still saved under its existing label.

Keep ContactRemoval stable through its callback and use removal.request to cancel the current request.
Serialize publication, collection/directory changes, and contact/recipient edits until the callback.
The callback sees request=0 and reports CLIENT_PARSE_DONE only after all required acknowledgements.
Failures and cancellation keep the live contact; earlier acknowledged revocations and page writes remain in effect.
Call contact_remove() again to retry; it repeats idempotent revocations and reloads the stored recipient pages.
The operation releases its staging on either outcome and needs no separate destroy call.
Immediate errors queue no callback; an absent contact reports CLIENT_NOT_FOUND.
All byte snapshots use the existing page upload paths and their pool-first allocation rules.
The node permission/blob handlers still need integration before this works against a live node.

## QR permission exchange

contact_exchange_begin() takes the expected peer public key and caller-owned ContactExchange state.
It creates our CONTACT permission once, saves the pending list, then registers its hash through permissions_update().
The completion callback observes READY only after APPLIED; the permission may then be displayed as a QR.
Use marshal_perm() and unmarshal_perm() around the host's QR rendering and scanning.
The expected peer identity comes from the user's QR exchange, not an arbitrary incoming network message.

contact_exchange_finish() accepts the scanned permission and a local display name.
It verifies CONTACT kind, both identities, and the peer's signature before calling contact_save().
The callback observes COMPLETE only after the contact page is stored and the live entry installed.
Registration failure returns to PREPARED; retrying begin preserves the same permission and hash.
Save failure or cancellation returns to READY; the user may retry the same scan without registering another permission.
Cancel an outstanding step through client_cancel_request() using exchange.request.
No new request type or reply codec is introduced for exchanging permissions over QR.

Keep the exchange structure stable until its asynchronous callback returns.
Between callbacks it owns no heap buffers, but its registered permission still matters for revocation.
Client owns a PendingContacts list of outgoing permissions, with one permission per peer.
The list is encrypted with data_key under the fixed owner-scoped BLAKE3("sz/pending-contacts") label, excluding NUL.
Its plaintext is version:u16=1, kind:u16=6, count:u32, then canonical CONTACT permissions.
The uploader snapshots and encrypts in one allocation, using the buffer pool first.
Only one pending-list PUT may be outstanding at a time.
Login loads the list after contact pages; a missing blob means no pending exchanges.
Starting a fresh exchange for a pending peer reuses the saved permission and registers the same hash again.
The node must treat duplicate registrations as successful no-ops.

Once the completed contact is stored, the client removes its pending record and saves the list again.
That cleanup is best effort and cannot turn a successfully stored contact into a failed exchange.
Login discards stale pending records only when their exact issued hash matches a completed contact.
Automatic expiry and explicit abandonment/revocation remain unfinished.
Discarding exchange state does not revoke a registered permission.
Peer-message reply binding and QR graphics remain separate work.

## References

- [Structures and lookup](../../client/src/contacts/contacts.h)
- [Page codec contract](../../client/src/contacts/contact_page_codec.h)
- [Codec implementation](../../client/src/contacts/contact_page_codec.c)
- [Contact tests](../../client/tests/contacts.c)
- [Page retrieval and saving](../../client/src/contacts/contact_page_requests.h)

- [QR exchange interface](../../client/src/contacts/contact_exchange.h) describes phases and caller ownership.
- [Pending storage](../../client/src/contacts/pending_contacts.h) describes the durable list and save contract.
