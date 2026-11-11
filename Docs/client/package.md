# Post packages

A package groups the post-data blob and its attachments before encryption.
The node stores ciphertext without interpreting these contents.
The client retains verified plaintext in its file cache, indexed by the ciphertext hash.
Feed pages and other small working state remain in memory.

## Format

All framing integers are big-endian.
The 14-byte header contains version:u16, currently 1, blob_count:u32, and created_at:i64.
Creation time is signed UTC seconds and belongs to the package, together with the blob count.
Set Package.created_at when constructing the package; loading exposes it through PackageFile.created_at.
Feed entries retain only the originator, package hash, and package key.
The count must be nonzero.
A table of blob_count lengths:u64 follows the header.
All blob payloads follow that table, in the same order.
Individual hashes are omitted; the whole encrypted package retains its hash.
Empty blobs are allowed.
Blob zero contains the remaining post data, currently mostly text.
Its internal format and attachment references are still undecided.

## Reading

Package code lives together in client/src/package/.
package.* supports construction; package_codec.* handles the byte format.
package_load.* handles retrieval and file access; package_prepare.* encrypts files for upload.
package_file.h defines the completed file and blob descriptors.

package_get_file() checks the local plaintext cache before requesting ciphertext.
On a miss, it decrypts bounded chunks and verifies authentication and the whole ciphertext hash.
Only verified plaintext is committed to the cache.
The package operation then reads the 14-byte header and successive batches of blob lengths.
The lengths must account for the exact plaintext file size.
Metadata remains provisional until these checks succeed.
One PackageLoad is attached directly to the network context through download and metadata reading.
The same ContextID cancels either stage, waiting for pending file I/O before cleanup.
Destination remains empty until success; no intermediate operation callback hands it off.
An explicit remote miss returns CLIENT_NOT_FOUND from response parsing.
The file callback receives STORAGE_NOT_FOUND after temporary-file cleanup.
A node fetch still in progress returns CLIENT_PENDING from parsing and STORAGE_PENDING through that callback.
This lookup is finished with an empty destination and no cache commit; retry later when the node has stored the package.
Transport failures and invalid replies report STORAGE_ERROR instead.
An immediately rejected close leaves a session for the caller to close explicitly.
No missing-content result removes the post from its feed automatically.
Metadata reads reuse one download buffer on a miss and acquire small scratch on a cache hit.
The callback receives a PackageFile with a pinned reader and descriptors containing sizes and file offsets.
No complete package payload is allocated in memory.

package_file_read() reads a slice of one enclosed blob into a caller-owned buffer.
Only one read may be outstanding for that package.
Keep the buffer and its descriptor alive until the filesystem callback returns ownership.
package_file_close() frees the descriptors and closes the reader, unpinning on completion.
See the [file cache design](storage.md) for cancellation and rejected-close handling.

## Fetching onto our node

The agreed client-requested batch operation will relay remote data through the current node to the client using owner authorization.
The current node forwards ciphertext without persisting a copy; automatic voucher redemption still stores its packages.
The relay request/permission structure and data framing remain to be defined.
The implementation described below is superseded: clients never request voucher redemption.
It uses voucher references and storage-status replies; it does not implement the relay.

[node_packages_fetch()](../../client/src/package/node_package_fetch.h) asks our node to store packages from accepted vouchers.
Supply 1..64 hash_voucher() values; their full packets already live on the node.
This is separate from package_get_file(), which downloads and decrypts a stored package into the client cache.
The function does not iterate the voucher inbox, change feeds, or start client package downloads automatically.

The caller owns one zeroed NodePackageFetch and keeps its address stable through attempts and retries.
Starting signs and copies the references into a pooled batch; caller input may be released afterward.
Polling sends a separate pooled copy through begin/write/end, preserving the signed snapshot while the host owns its buffer.
One context stays open for the initial results and out-of-order completions; pending work causes no further sends.
The parser retains only one frame, at most 138 bytes, and immediately applies decoded results to response.items.
Incoming host slices are never retained; the protocol allows fragments or several frames in one slice.

The optional on_item callback reports each initial STORED/PENDING/DENIED status in request order.
Pending items later report STORED or FAILED as their completion arrives.
Indices always refer to the original reference order; keep any application mapping needed to download a completed package.
Once none remain pending, ready reports CLIENT_PARSE_DONE, which means a complete response, not that every package was stored.
Inspect individual results; a whole-batch denial instead reports CLIENT_DENIED, and transport/framing/cancellation failures report CLIENT_ERR.
initial_received indicates whether response contains validated node results; partial progress remains available after an interrupted attempt.
The host must report response EOF before completion through client_request_failed.

An item callback may cancel its request; cleanup waits for that callback to return before invoking ready.
The final callback may retry or destroy the operation, even while the host retains its separate outgoing buffer.
A fully stored batch releases the snapshot before ready; failed/mixed attempts retain it for node_packages_fetch_retry or destruction.
Retry resends the exact signed batch, resets receive progress, and may report the same items again.
The node must reuse stored copies/pending jobs; disconnecting this response does not cancel durable accepted jobs.
Node job handling remains unwired.
The agreed voucher flow instead fetches automatically on the node and gives the client ready vouchers to process.

## Creating and uploading

Package is a construction input with blob sizes and byte views.
package_init() can allocate its descriptors and one shared plaintext buffer.
Populate the blob views separately and destroy owned storage with package_destroy().
That destructor wipes the shared plaintext buffer before freeing it.
Views into the buffer become invalid when it is destroyed.

Start with a zero-initialized PackageMarshaler.
marshal_package() fills caller-owned output chunks without allocation or encryption.
Keep the package and descriptors unchanged until PACKAGE_DONE.
Headers, lengths, and payloads may split across output chunks.
Write these chunks to a plaintext file before preparation.
The caller is responsible for that construction and file-writing flow.

package_prepare() reads an already-marshaled plaintext file into one pooled chunk buffer.
It encrypts each chunk in place and writes temporary ciphertext.
Its callback returns a sealed ciphertext session and the complete ciphertext hash.
Preparation borrows a sealed temporary plaintext source exclusively.
After sealing ciphertext, it closes the source and discards temporary plaintext before reporting success.
A submitted source close consumes its session even when removal reports an error.
Earlier failures or a rejected source close restore the original source callback and leave it open.
Preparation does not populate the plaintext cache; later reads use package_get_file().
Use package_prepare_cancel() to wait for outstanding source reads before discarding output.
blob_put_file() uploads the sealed ciphertext through bounded networking buffers.
The caller closes temporary ciphertext after acknowledgement, or retains it for an explicit retry.
post_publish() uploads the changed feed page before its referenced package.
Rollover uploads the changed directory first.
The live feed stays unchanged until every required upload is acknowledged.
Failure retains the staged page and exact ciphertext for retry.
Successful publication installs the staged feed state; opening the package later uses normal retrieval.

## Limits

Encrypted packages are limited to 64 MiB, including encryption and package framing.
The host supplies the plaintext file-cache budget to init_client().
The client tracks membership, pins, and LRU eviction; temporary staging files are outside that budget.
File preparation and retrieval use pooled chunks rather than complete payload allocations.

## References

- [PackageFile](../../client/src/package/package_file.h) holds file metadata and the pinned session.
- [Package codec](../../client/src/package/package_codec.c) parses the header and lengths and marshals creation input.
- [Package retrieval](../../client/src/package/package_load.c) reads metadata and exposes bounded blob reads.
- [Package preparation](../../client/src/package/package_prepare.c) encrypts plaintext files in chunks.
- [Post publication](../../client/src/feed/post_publish.c) sequences package and feed-page uploads.
- [File-backed tests](../../client/tests/package_file.c) cover retrieval, metadata validation, reads, and cancellation.
- [Codec tests](../../client/tests/package.c) cover length batches, malformed metadata, and output boundaries.

## TODO

- Define the post-data blob and attachment-reference format.
- Connect package construction and plaintext file writing to user actions.
- Add recipient voucher delivery to publication.
