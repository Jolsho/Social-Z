# Inbox pages

The inbox exposes recent messages without loading the entire account inbox.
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
A pooled receive buffer keeps at most 735 unparsed wire bytes between calls.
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

Node pagination/storage and client message validation/handling remain unfinished.
No automatic inbox fetch, cache eviction, or read-state update is performed.

## References

- [inbox.h](../../client/src/inbox/inbox.h) defines loaded page ownership.
- [inbox.c](../../client/src/inbox/inbox.c) installs, refreshes, finds, and unloads pages.
- [inbox_requests.h](../../client/src/inbox/inbox_requests.h) defines paged fetch and callback lifetime.
- [inbox_requests.c](../../client/src/inbox/inbox_requests.c) handles sending, streaming parsing, and cleanup.
- [inbox_read_state.c](../../client/src/inbox/inbox_read_state.c) applies acknowledged read/unread changes.
- [inbox_pages.c](../../client/tests/inbox_pages.c) exercises fragmentation, pagination, refreshes, and failures.
- [inbox_read_state.c tests](../../client/tests/inbox_read_state.c) cover acknowledgement order and ownership.
