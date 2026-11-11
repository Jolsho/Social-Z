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
A pooled receive buffer keeps at most 705 unparsed wire bytes between calls.
Each complete message is immediately decoded into owned staging memory; no complete encoded page is accumulated.
Typed message arrays grow as needed, bounded by the declared page size and record sizes.
Read/unread flags and full permission bytes are retained with every decoded message.

Only complete pages are installed in Client.inbox.
A refresh replaces the same block rather than appending a duplicate page.
Failed refreshes discard staging and preserve the previous page.
At most one inbox request is active, whether fetching or updating a flag; serialize edits through its callback.
This operation neither marks messages read nor validates their signatures, decrypts bodies, or changes feeds.
Message handlers must perform those checks before acting on decoded data.

## Completion and lifetime

CLIENT_OK means queued; the callback reports CLIENT_PARSE_DONE and the installed borrowed page on success.
CLIENT_NOT_FOUND with no page means no matching block remains; existing cached pages are preserved.
CLIENT_DENIED reports rejection; CLIENT_ERR covers transport, framing, allocation, and cancellation failures.
Immediate setup errors queue no callback.
Cancel through client_cancel_request using the returned ContextID.
The attempt's staging is released before its callback; the host's outgoing buffer may still be outstanding.
The callback may start another fetch, but borrowed page/message views can move when later pages are installed or removed.

## Read state

inbox_set_read takes a valid loaded InboxRecord view and the desired INBOX_READ or INBOX_UNREAD value.
The operation hashes the message identity, signs INBOX_SET_READ, and queues it through normal polling.
Keep the inbox collection and message arrays stable until its callback; the operation borrows that view.
Its request shares Inbox.request with fetching so a refresh cannot replace the selected record while updating it.
Only an acknowledged OK changes the local flag; denial, cancellation, malformed replies, and transport failure preserve it.
The message hash stays unchanged because read/unread is excluded from identity.
Updates do not remove messages or refresh block expiry.
An already absent/expired remote message is an idempotent success; updating a cached copy does not recreate it remotely.
Even a matching cached flag submits a request because the node's current value may differ.
Lost replies can follow an applied remote update; locate the record again and retry the same desired flag.

InboxReadCallback reports CLIENT_PARSE_DONE, CLIENT_DENIED, or CLIENT_ERR once per queued attempt.
Immediate errors queue no callback.
The callback may unload the page or start another inbox request, even while the host retains the outgoing send copy.
An InboxRecord view may move after subsequent fetches; obtain a current view before a later update.
inbox_read_state.c owns one small operation state and accumulates the six-byte reply across host slices.
Sending reuses inbox_send_request, the same begin/write/end bridge used by page fetches.

## Voucher pages

Client.voucher_inbox owns a separate VoucherInbox vector of loaded VoucherPage values.
Each page holds block metadata and an owned array of VoucherSubmission packets, newest first.
Packets contain CONTACT permission:138, FEED permission:309, and signed voucher:285, totaling 732 bytes.
There is no outer message kind or read flag; the signed voucher keeps its existing format and wrapped key.
The same packets are already used in outgoing voucher batches.

voucher_inbox_get_page signs VOUCHER_INBOX_GET=11 with the owner key.
Its cursor, byte limit, reply header, and block header follow the message fetch conventions above.
The request kind distinguishes the queues and is covered by the signature.
VoucherInbox.request serializes voucher-page changes independently of Inbox.request.
A voucher fetch can remain active while the message inbox fetches or updates a read flag.

One VoucherPageLoad tracks the reply, block header, and packet stages.
A pooled fragment buffer accumulates at most one 732-byte packet; host slices are never retained.
The block's payload must be a multiple of 732; its exact packet count determines one decoded-array allocation.
Packets are copied into staging immediately, without accumulating the complete encoded page.
Only a complete page is installed; a failed refresh preserves the previous page.
The callback and cancellation rules match inbox_get_page, returning a borrowed VoucherPage on success.
voucher_inbox_find_page and voucher_inbox_remove_page access or unload explicitly fetched pages.
Neither removal nor fetching acknowledges remote processing or deletes queued vouchers.

voucher_prepare_post in [voucher_receive.h](../../client/src/feed/voucher_receive.h) checks one decoded packet against current contacts and issued-permission hashes.
It verifies permissions, decrypts the destination feed ID, and unwraps the package key into the existing packed post format.
It leaves the packet and client state unchanged.
Pass its destination/post output to feed_post_save to persist the reference with current-page duplicate checks.
Automatic voucher iteration and package-fetch submission remain unwired.

## Planned voucher processing

The node will enforce a separate voucher quota so automatic deliveries cannot fill the interactive inbox.
Process available vouchers without waiting for the user to open a post.
Validate the current contact/feed authorization, unwrap the package key, and save the feed entry.
After feed-save acknowledgement, submit an owner-signed batch asking our node to fetch the accepted packages.
The shared FETCH_PACKAGES format references up to 64 hash_voucher() identifiers instead of resending their full packets.
Its reply maps each reference to STORED, PENDING, or DENIED; a stored copy or existing job requires no new peer transfer.
That response stays open and reports each pending index as STORED or FAILED as it finishes.
The client can act on each completion immediately and closes the context once no pending items remain.
No separate subscription is needed; a dropped connection stops updates while accepted node jobs continue.
Call node_packages_fetch after saving references; collect accepted voucher identifiers before releasing their source page.
Its item callbacks report progress immediately, while the final callback waits for the batch to settle.
Automatic inbox-to-feed-to-fetch orchestration remains unwired.
The node stages ciphertext from the authorized sender and persists it only after exact size/hash verification.
Its destination label is the package ciphertext hash, scoped by the receiving client's public key.
The post's originator remains its author; subsequent package reads use the recipient's storage namespace.
The node can finish this work while the client is offline; relay-only delivery remains future work.
PENDING means a node fetch is already underway, rather than a definitive missing package.
Once stored, the client can retrieve, decrypt, and commit plaintext to its local cache.
Repeated vouchers reuse the existing feed entry and ensure the package is available rather than appending again.
The user-facing inbox's read/unread state is independent of these actions.
Package-fetch failure leaves the saved reference for retry, following the agreed explicit-unavailability handling.

Node pagination/storage, fetch jobs, and automatic client message/voucher processing remain unfinished.
Fetching a page performs structural decoding only; it does not unwrap keys or apply feed changes.
No automatic inbox fetch, cache eviction, or read-state update is performed.

## References

- [inbox.h](../../client/src/inbox/inbox.h) defines loaded page ownership.
- [inbox.c](../../client/src/inbox/inbox.c) installs, refreshes, finds, and unloads pages.
- [inbox_requests.h](../../client/src/inbox/inbox_requests.h) defines paged fetch and callback lifetime.
- [inbox_requests.c](../../client/src/inbox/inbox_requests.c) handles sending, streaming parsing, and cleanup.
- [inbox_read_state.c](../../client/src/inbox/inbox_read_state.c) applies acknowledged read/unread changes.
- [inbox_pages.c](../../client/tests/inbox_pages.c) exercises fragmentation, pagination, refreshes, and failures.
- [inbox_read_state.c tests](../../client/tests/inbox_read_state.c) cover acknowledgement order and ownership.
- [voucher_pages.h](../../client/src/inbox/voucher_pages.h) defines separate voucher-page ownership.
- [voucher_page_requests.c](../../client/src/inbox/voucher_page_requests.c) streams fixed packets into staging.
- [voucher_pages.c tests](../../client/tests/voucher_pages.c) cover fragmentation, queue independence, and failures.
