# Inbox pages

The message inbox exposes invitations and replies without loading the entire account inbox.
Vouchers use a separate collection and fetch operation described below.
One client page corresponds to one node inbox block.
Pages and their messages are newest first by node admission order.
Refreshing the newest page picks up arrivals; an older-than block cursor keeps older navigation stable.

Client.inbox owns an Inbox vector of loaded InboxPage values, ordered by descending block ID.
Each page owns an array of decoded InboxRecord messages with size/capacity, block metadata, and has_older.
Only requested pages are loaded; inbox_remove_page explicitly releases one page.
inbox_find_page returns a borrowed view; retain block IDs rather than pointers across refreshes or vector changes.
Destroying the client releases all remaining pages and their arrays.

## Fetching

Call inbox_get_page with before_block_id=0 to request the newest retained block.
To move backward, pass the last page's block ID; the node returns its newest retained block below that ID.
Expired gaps are skipped without changing the cursor's meaning.
has_older is a hint from the returned view, not a promise that those older blocks remain available later.
The caller supplies a maximum encoded page size in bytes, including its 22-byte block header.
A starting limit of 64 * 1024 matches the suggested node block size; larger limits can be chosen explicitly.

The operation signs INBOX_GET and sends it through the existing polling and host begin/write/end hooks.
One flat InboxPageLoad holds parsing progress, staging, and its callback on the request context.
Its three stages are the 15-byte reply header, the 22-byte block header, and complete message records.
The reply declares the page's total encoded size and whether older blocks exist.
The parser rejects oversized replies, inconsistent lengths, zero/out-of-range block IDs, malformed records, and trailing bytes.
An incomplete response remains pending; the host must report failure if delivery ends before completion.

Incoming slices are borrowed only during parsing.
A pooled receive buffer keeps at most 704 unparsed wire bytes between calls.
Each complete message is immediately decoded into owned staging memory; no complete encoded page is accumulated.
Typed message arrays grow as needed, bounded by the declared page size and record sizes.
Each decoded message retains its full permission bytes.

Only complete pages are installed in Client.inbox.
A refresh replaces the same block rather than appending a duplicate page.
Failed refreshes discard staging and preserve the previous page.
At most one inbox fetch is active. Serialize page changes through its callback.
Message handlers verify signatures and decrypt bodies before applying changes to feeds.

## Completion and lifetime

CLIENT_OK means queued; the callback reports CLIENT_PARSE_DONE and the installed borrowed page on success.
CLIENT_NOT_FOUND with no page means no matching block remains; existing cached pages are preserved.
CLIENT_DENIED reports rejection; CLIENT_ERR covers transport, framing, allocation, and cancellation failures.
Immediate setup errors queue no callback.
Cancel through client_cancel_request using the returned ContextID.
The attempt's staging is released before its callback; the host's outgoing buffer may still be outstanding.
The callback may start another fetch, but borrowed page/message views can move when later pages are installed or removed.

## Apply invitation replies

Use `inbox_get_page_with_replies` to fetch one page and apply its replies to the source feeds.
Supply a clock that returns current UTC seconds.
The client validates each reply before loading its recipient list and again when the list arrives.
It saves one permission at a time and waits for storage before proceeding.
Fetching the same page again can retry failed writes. The recipient list deduplicates permissions already saved.
Incoming invitations remain in the page for the user to accept.

## Submit invitations and replies

Pass a prepared invitation to `inbox_submit`. Include the prepared FEED permission when sending a reply.
Wait for `feed_permission_register` to complete successfully before submitting a reply.
The client copies the message, attaches the current contact permission, and signs the submission.
`CLIENT_PARSE_DONE` means the sender node queued the message durably. Peer delivery happens independently.

## Voucher pages

Client.voucher_inbox owns a separate VoucherInbox vector of loaded VoucherPage values.
Each page holds block metadata and an owned array of VoucherSubmission packets, newest first.
Packets contain CONTACT permission:138, FEED permission:309, and signed voucher:317, totaling 764 bytes.
The same packets are already used in outgoing voucher batches.

voucher_inbox_get_page signs VOUCHER_INBOX_GET=11 with the owner key to pull ready deliveries.
The node must include only vouchers whose packages are durably stored; node filtering remains unwired.
Its cursor, byte limit, reply header, and block header follow the message fetch conventions above.
The request kind distinguishes the queues and is covered by the signature.
VoucherInbox.request serializes voucher-page changes independently of Inbox.request.
A voucher fetch can remain active during a message inbox fetch.

One VoucherPageLoad tracks the reply, block header, and packet stages.
A pooled fragment buffer accumulates at most one 764-byte packet; host slices are never retained.
The block's payload must be a multiple of 764; its exact packet count determines one decoded-array allocation.
Packets are copied into staging immediately, without accumulating the complete encoded page.
Only a complete page is installed; a failed refresh preserves the previous page.
The callback and cancellation rules match inbox_get_page, returning a borrowed VoucherPage on success.
voucher_inbox_find_page and voucher_inbox_remove_page access or unload explicitly fetched pages.
Neither removal nor fetching acknowledges remote processing or deletes queued vouchers.

voucher_prepare_post in [voucher_receive.h](../../client/src/feed/voucher_receive.h) checks one decoded packet against current contacts and issued-permission hashes.
It verifies permissions, decrypts the destination feed ID, and unwraps the package key into the existing packed post format.
It leaves the packet and client state unchanged.
Pass its destination/post output to feed_post_save to persist the reference with current-page duplicate checks.

## Acknowledging ready vouchers

voucher_inbox_acknowledge() submits hash_voucher() IDs after their feed entries have been saved.
It copies the IDs before returning and signs VOUCHER_INBOX_ACK=12 using the shared hash-batch format.
One pooled outgoing buffer holds the request; a small context retains the IDs and six-byte reply across callbacks.
The request shares VoucherInbox.request with page pulls, so refreshes cannot race local removal.
An APPLIED reply removes matching vouchers from every loaded page while preserving the other packets and block cursors.
Missing or repeated IDs are harmless; failed, canceled, malformed, or rejected replies preserve loaded packets.
The callback reports CLIENT_PARSE_DONE, CLIENT_DENIED, or CLIENT_ERR after operation cleanup.
The caller can release input IDs immediately and retry them after failure; loaded page views can change after success.
An outgoing buffer held by the host stays valid until returned, even after the callback.
Acknowledgement never requests redemption or deletes packages; the node removes only ready entries owned by the signer.
Node ready-list storage and acknowledgement handling remain to be implemented.

## Processing one ready page

Start a caller-owned pass with `voucher_page_pass_start()` and drive it with `client_poll()`.
The pass pulls one page and groups prepared vouchers by destination feed, preserving their order within each feed.
It fills available space on the current feed page before rolling over and writes each changed page once.
It acknowledges the vouchers covered by confirmed page saves as a batch.
Preparation failures leave those vouchers queued and allow the scan to continue.
A feed save failure stops the scan and retains the staged save while earlier successes are acknowledged.
`voucher_page_pass_retry()` resends pending acknowledgement hashes first or retries the staged save once earlier acknowledgements have succeeded.
The completion callback reports the page cursor and any error through the pass and its result.
Serialize voucher page edits, permission edits, and feed writes until the pass and any staged save retry are finished.
Periodic pulling remains to be implemented. [Page pass API](../../client/src/inbox/voucher_page_pass.h)

## Planned voucher processing

The node will enforce a separate voucher quota so automatic deliveries cannot fill the interactive inbox.
The node automatically fetches packages using admitted vouchers, including while the client is offline.
The receiving node chooses when to fetch; it can wait for capacity or coordinate timing with the source within voucher expiry.
Any peer-busy exchange remains to be defined.
Clients send vouchers out; they never submit vouchers or voucher hashes for redemption.
The node stages ciphertext from the authorized sender and persists it only after exact size/hash verification.
Its destination label is the package ciphertext hash, scoped by the receiving client's public key.
An existing stored copy or active transfer is reused without discarding distinct voucher deliveries.
Only after durable storage does the node put the voucher and required permissions on the user's ready list.
The logged-in client periodically pulls that list, validates current authorization, unwraps the key, and saves the feed entry.
After the feed save succeeds, it acknowledges the voucher so the node can remove the ready entry.
Reading the list does not consume it; signed acknowledgements must tolerate retries.
The ready-list retention policy remains to be defined; the shared acknowledgement request and client handler are implemented.
Signed voucher expiry limits node redemption; completed deliveries remain processable under separate ready-list retention.
Client processing no longer needs to submit a fetch batch or monitor node transfer completions.
The post's originator remains its author; subsequent package reads use the recipient's storage namespace.
Client-requested relaying remains separate from this persistent voucher delivery.
PENDING means a node fetch is already underway, rather than a definitive missing package.
Once stored, the client can retrieve, decrypt, and commit plaintext to its local cache.
Current-page duplicate checks can reuse an existing feed entry before acknowledging its voucher.
Client-requested remote relays remain a separate batch operation, using owner authorization rather than vouchers.
The current node forwards ciphertext to the client without persisting a copy or adding a ready-list entry.
The relay request and data framing remain undefined; the former client redemption API has been removed.

Node pagination/storage, automatic redemption, and ready-list handling remain unfinished.
Fetching a page performs structural decoding only; it does not unwrap keys or apply feed changes.
The caller initiates inbox fetches and cache eviction.

## References

- [inbox.h](../../client/src/inbox/inbox.h) defines loaded page ownership.
- [inbox.c](../../client/src/inbox/inbox.c) installs, refreshes, finds, and unloads pages.
- [inbox_requests.h](../../client/src/inbox/inbox_requests.h) defines paged fetch and callback lifetime.
- [inbox_requests.c](../../client/src/inbox/inbox_requests.c) handles sending, streaming parsing, and cleanup.
- [inbox_pages.c](../../client/tests/inbox_pages.c) exercises fragmentation, pagination, refreshes, and failures.
- [voucher_pages.h](../../client/src/inbox/voucher_pages.h) defines separate voucher-page ownership.
- [voucher_ack.c](../../client/src/inbox/voucher_ack.c) sends signed acknowledgements and prunes loaded copies after confirmation.
- [voucher_page_requests.c](../../client/src/inbox/voucher_page_requests.c) streams fixed packets into staging.
- [voucher_pages.c tests](../../client/tests/voucher_pages.c) cover fragmentation, queue independence, and failures.
