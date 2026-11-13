# Client networking

The networking layer is meant to track exchanges while they are in progress.
The client should be able to request data and continue handling the interface.
A context connects the outgoing request to the parser for its eventual response.

Networking is organized around request contexts.
A ContextID refers to the state used for an exchange.
The client can associate send and receive buffers with that context.

A context can be dead, idle, sending, receiving, or closing.
Dead contexts are available for reuse; closing contexts still have ownership to drain.
It also records which parser should handle the response.
Released contexts are put back on a free list.

## Files

networking/ holds contexts, networking buffers, and response dispatch.
account/login.c groups username request preparation, sending, and reply handling.
common/src/requests/requests.c holds the username request and response metadata byte formats.
blob/blob_transfer.* currently assembles encrypted transfer chunks in client-owned storage.
blob/blob_get.* submits GET requests; blob/blob_put.* handles uploads and shared byte sending.
blob/encrypted_blob_load.* connects memory-backed transfers to decryption and plaintext consumers.
crypto/ holds symmetric encryption, encrypted-blob framing, and chunk reading.
Account, feed-page, and package plaintext formats live beside their feature code.
networking/dispatch.c contains the response handler table; dispatch.h declares it.
networking/networker.c handles returned send buffers without triggering login requests.
Requests share a version and RequestKind prefix and use parse_request().
Account retrieval is the special case that resolves a username.
Generic blob operations will retrieve, insert, and delete all other content.
Feeds, packages, voucher lists, and permission lists share those operations.
Their contents are decoded locally by the client.

## Request flow

Create a context.
Marshal the request into bytes.
Open a logical request through request_begin().
Append its bytes through request_write().
Close its body through request_end().
Pass response bytes into client_parse_response().
Dispatch to the parser registered for that context.
Return buffers and release the context when finished.

The public API expects sending to be asynchronous.
An accepted write gives the host ownership of the outgoing buffer.
A rejected write retains no buffer.
The host can return a write buffer immediately.
Responses begin at request_end() or later.
Ending the body does not release an outstanding buffer.
All three hooks report immediate failure through their return value.
Later transport failures call client_request_failed() after stopping delivery.
client_cancel_request() calls request_abort() and releases operation state.
Abort stops delivery but may return a retained buffer later.
The response parser borrows the bytes passed to it.
Buffer ownership matters because the pool reuses that memory.
The host returns the original outgoing buffer through client_return_buffer().
The descriptor remains in the context send-buffer array.
Incoming bytes may disappear after parsing returns, so retained data is copied.
Login cancellation wipes its password immediately.
Context reuse waits until any host-held request buffer is returned.

client_parse_response() reports accepted bytes through its consumed output parameter.
A successful blob GET starts with a version, request kind, success status, ciphertext hash, and 64-bit ciphertext size.
Exactly that many raw ciphertext bytes follow.
Host callbacks can split the header or ciphertext at any byte.
CLIENT_NOT_FOUND means an explicit terminal BLOB_GET_NOT_FOUND response before any blob data.
CLIENT_PENDING means the node is still fetching this owner-scoped blob.
Both close this lookup without treating the reply as a transport failure.
Pending does not keep a subscription open or start another peer fetch; retry retrieval later.
Malformed replies and transport failures remain errors, not evidence that an object is absent.
Package retrieval reports STORAGE_NOT_FOUND or STORAGE_PENDING to its file callback after staging cleanup.
Neither outcome removes feed entries or repairs missing pages automatically.
On CLIENT_OK, the host retains any remainder and offers it again after response_resume().
Handlers pause through networker_pause_response() before returning partial consumption.
They may also pause after consuming a complete slice if their buffers are occupied.
Paused contexts accept zero bytes until networker_resume_response() enables delivery.
Both helpers notify the host through response_pause() and response_resume().
Resume schedules later delivery; neither host hook may recursively enter response parsing.
Other contexts continue independently, although shared transports must handle their own buffering.
Abort, failure, and completion discard retained input and stop delivery for that request.
Existing memory-backed operation handlers still consume whole slices.
package_get_file() uses partial consumption and resumes delivery from filesystem write completion.

The design leaves room for native and WebAssembly integration.

The public networking entry points in client.c delegate to networker.c.
Context ownership, response dispatch, and cancellation stay in networking.
Networker functions take Networker*.
The networker keeps references to its owning Client and buffer pool.
Parser, sender, and cleanup callbacks take Client* directly.
Host transport hooks receive that same Client*.

## Cleanup

client_cancel_request() first aborts transport delivery, then closes the context.
networker_close_context() enters CON_CLOSING and invokes the registered cleanup once.
Cleanup returns CLEANUP_DONE if it released the operation resources immediately.
It returns CLEANUP_WAIT if a later filesystem callback must finish the job.
During that wait, the operation remains attached through the context pointer.
Closing contexts reject parsing and resume calls, and cannot be reused.

The final callback releases its operation resources and calls networker_cleanup_done().
Successful downloads call this directly after handing the file to their caller.
They do not run the cancellation cleanup handler.
Networking clears the operation pointer and recycles the ID once the send buffer belongs to the client.
If transport still owns that buffer, its eventual return completes release.
Both callback orders follow the same rule: no operation state and no host-owned buffer before reuse.
Drain filesystem callbacks and return transport buffers before destroying the client.

## Host poll

Call client_poll(client) after delivering host events, independently of rendering.
It delegates to networker_poll(), which checks one outgoing context and advances the cursor.
A context waiting for its host-held buffer is skipped for that turn.
The result is true while outgoing contexts remain, including waiting ones.

Outgoing contexts form one singly linked list in the networker.
Free and sender lists share one next link because their membership never overlaps.
ContextState records sender membership through CON_SENDING, without a separate flag.
Senders register once and leave the list when their request body is complete.
Cancellation removes the ID before the context can be reused.
HandlerEntry groups parse_response, sender, and cleanup callbacks.
The optional sender performs one bounded outgoing step per turn.
Returning a buffer only releases it; a later poll resumes sending.
Response parsing processes supplied bytes immediately.
Existing login and retrieval operations have no sender and still submit directly.
blob_put() queues a signed insertion of prepared ciphertext under the logged-in owner.
Its source bytes remain borrowed and unchanged until completion, failure, or cancellation.
The first sender turn writes the PUT header; later turns copy at most 64 KiB per write.
Outgoing buffers are pooled copies, so operation cleanup never frees a host-held source view.
After the last write, the context leaves the sending list and waits for the storage reply.
A STORED reply completes it; rejection or malformed replies close it with an error.
Source bytes may then be released even if the host still holds its final pooled copy.

blob_put_file() uses the same signed request, sender, and reply parser with a readable ciphertext file.
It reads at most 64 KiB directly into the networking send buffer before each body write.
send_owner records whether the client, filesystem, or transport owns the networking send buffer.
Only client ownership permits sending again or returning its allocation to the pool.
Cancellation defers upload cleanup until an outstanding filesystem read returns.
The borrowed file callback is restored afterward, and the caller closes or retries its temporary file.

blob_put_on_complete() attaches a client-side callback before polling the queued upload.
It runs once after upload resources are released and the borrowed file callback is restored.
CLIENT_PARSE_DONE means a verified storage acknowledgement; CLIENT_ERR covers other endings.
The callback can queue the next upload while the old context ID remains reserved.
Returning a retained transport buffer later does not invoke completion again.

Post publication has its own handler instead of chaining BlobUpload completion callbacks.
RequestContext.context points directly to its caller-owned PostPublication.
One context survives the package, feed-page, and optional feed-directory PUTs within an attempt.
The response parser advances the phase; the sender starts the next request on a later poll.
It waits for the previous send buffer before reusing the same ID with request_begin().
A terminal parse result ends delivery for that request; a later begin starts a new request lifetime.
blob_upload_write_next() shares sending mechanics using supplied progress fields, without owning them.
Failed attempts detach publication after outstanding file I/O drains and preserve staging for retry.

## Why contexts exist

Different requests can need different response parsers.
Recording a handler ID keeps the transport from needing to understand posts.
The transport only has to deliver bytes with the matching context ID.
The data layer handles what those bytes mean.

Send and receive buffers are tracked separately.
Releasing them returns their memory to the client's buffer pool.
A context can then be reused for another exchange.

## References

- [client/src/networking/networker.h:54](../../client/src/networking/networker.h#L54) defines each context state record.
- [client/src/networking/networker.h:74](../../client/src/networking/networker.h#L74) groups states, buffers, and handlers.
- [client/src/networking/networker.h:46](../../client/src/networking/networker.h#L46) defines the context states.
- [client/src/networking/networker.c:54](../../client/src/networking/networker.c#L54) allocates a context from the free list.
- [client/src/networking/networker.c:71](../../client/src/networking/networker.c#L71) releases a context and its buffers.
- [client/src/networking/networker.c:118](../../client/src/networking/networker.c#L118) dispatches a response to its parser.
- [client/src/networking/context.c:36](../../client/src/networking/context.c#L36) ensures a buffer has sufficient capacity.
- [client/src/networking/dispatch.c](../../client/src/networking/dispatch.c) registers internal response handlers.

## TODO

- Connect node upload storage and define the browser transport mapping.
  Blob insertion uses multiple writes; login and retrieval requests use one.

- Complete transport handling for partial responses and buffer lifetimes.
  [client/src/client.h:17](../../client/src/client.h#L17)
