# Client file cache

The host contract is in [sz_client/storage.h](../../client/include/sz_client/storage.h).
The client manager is in [filesystem/](../../client/src/filesystem/).
Session tracking, completion polling, the cache index, and single-file LRU eviction are implemented.
Package preparation, upload, and encrypted blob retrieval use temporary storage.
File-backed package access keeps only blob sizes and offsets in memory.
Native/browser host adapters remain unfinished.
memory/ holds the separate buffer pool and RAM ciphertext cache.
File-cache membership, pins, and storage-budget accounting remain in filesystem/.

## Startup and ownership

The host wipes the entire client file store before initializing each client session.
This includes plaintext, temporary files, and deterministically labeled blobs.
Finish asynchronous cleanup before calling init_client(file_cache_budget).
The client index starts empty; no inventory or retained namespace is needed.

The cache stores plaintext under the hash of its complete ciphertext.
Ciphertext is temporary for preparation/upload or decryption.
Native paths and browser handles belong to the host.
Keys, cache membership, and eviction decisions belong to the client.
The host must not independently evict files.

## Index and LRU

file_cache_contains() checks membership synchronously.
Pending commits and deletions are unavailable.
A known miss can start network retrieval without submitting a local open.
filesystem_open(STORAGE_READ) also handles misses locally through a deferred NOT_FOUND callback.
A hit is pinned before host submission and released after failed open or completed close.
An unexpected host NOT_FOUND invalidates the entry and allows network fallback.
Other I/O errors are reported to the operation.

Successful writes track the temporary file length.
Before commit, the manager reserves cache metadata and budget.
Commit success publishes the entry; failure rolls back the reservation.
Duplicate commits reuse immutable entries without charging twice and pin them during publication.

filesystem_evict() selects one least recently used, unpinned entry.
Reads and successful publication update recency.
The file becomes unavailable before its delete is submitted.
Only successful deletion releases its charged space.
Failure leaves it unavailable and charged; filesystem_remove() can retry by hash.
The host treats deletion of an already absent file as success.
The hash cannot be committed again while deletion is pending or blocked.
This prevents an old deletion from removing newly published contents.

The host supplies the plaintext file budget in bytes to init_client(file_cache_budget).
It chooses the allowance for its environment and reserves separate space for temporary staging.
There is no fixed default in the client core.
This limits files on the device; the in-memory index holds only their metadata.
It counts retained files and pending commits, excluding index memory and temporary staging.
A full budget reports STORAGE_FULL and leaves staging open.
The owning operation can evict a file, wait for deletion, then retry commit.
The manager does not automatically chain those operation steps.

## Host calls and completion

storage_open() opens cached plaintext or creates an unnamed temporary writer.
storage_read() reads a bounded slice at an explicit offset.
storage_write() appends an entire supplied chunk.
storage_seal() finishes writing and makes the same temporary session readable.
storage_commit() publishes verified plaintext under its ciphertext hash and closes the session.
storage_close() releases a reader or discards temporary storage.
storage_remove() deletes one cached file using a fresh session ID.

The client assigns StorageID and reserves it until terminal completion is delivered.
Only one host call may be outstanding per session.
Different sessions may progress independently.
Host acceptance returns CLIENT_OK and requires exactly one later completion.
Immediate rejection retains nothing and produces no host callback.
The manager converts rejection into a deferred error.
Rejected close/commit submission leaves the existing session open for retry or cleanup.
An accepted close/commit is terminal even when its completion reports failure.

The host calls client_storage_ready() for open/seal completion.
It calls client_storage_buffer_ready() to return read/write buffers.
It calls client_storage_finished() for commit/close/remove completion.
These mark readiness; client_poll() delivers one filesystem completion before polling networking.
The operation callback inspects its FileSession and submits the next step.
Its borrowed context survives until terminal completion.

Host callbacks run on the client thread.
Workers must synchronize completion delivery through a host-owned queue or equivalent handoff.
No internal worker threads or cross-thread event queue are introduced here.

## Buffer ownership and cancellation

The host retains the original Buffer descriptor and allocation during accepted read/write calls.
Return both unchanged in identity, including on failure.
The client cannot inspect, resize, or reuse them while pending.
Read size requests a count within capacity; completion replaces it with the actual count.
Success fills that count unless EOF is reached; zero bytes means EOF.
Writes append the complete supplied count and leave buffer size unchanged.
Names are borrowed during submission; copy them if retained.

Cancellation waits for outstanding I/O to return ownership, then closes the session.
It suppresses intermediate operation callbacks while cleanup runs.
A commit already submitted may still succeed.
Drain all sessions and completions before destroying the client.

## Next integration

package_prepare() encrypts an already-marshaled plaintext package file into a separate temporary file.
It reads a bounded slice, encrypts it in place, and waits for its append before reading again.
Hash ciphertext as it is written; seal only after preparation finishes.
Its callback receives a sealed file session whose name contains the complete ciphertext hash.
Preparation returns its pooled buffer before handing that session to the caller.
Failures/cancellation close staging; a rejected close leaves the session for the caller to retry.
The source is an exclusively borrowed, sealed temporary plaintext session.
After sealing ciphertext, preparation closes the source to discard temporary plaintext.
The success callback runs only after source cleanup succeeds.
A submitted close consumes the source session even when removal reports an error.
Earlier failures or rejected source close restore its original callback and leave it open.
Preparation does not create a plaintext cache entry; later reads use normal package retrieval.
Use package_prepare_cancel() during preparation so pending source reads finish before cleanup.
Neither complete plaintext nor ciphertext needs to be held in memory by this operation.
The final hash is needed before sending the signed PUT header.
blob_put_file() borrows the sealed ciphertext session and reads slices into the networking send buffer.
The sender waits for each file read and transport buffer return before proceeding.
Cancellation keeps its network context reserved until any filesystem-owned buffer returns.
Upload completion restores the file callback and leaves it open for the caller to close or retry.
After successful acknowledgement, the caller closes the temporary ciphertext session.

package_get_file() checks cached plaintext by the expected ciphertext hash.
A hit opens a pinned reader without sending a request.
A miss decrypts incoming chunks in place into two pooled buffers, each fitting one encrypted chunk.
One buffer can receive while the other is owned by a sequential file write.
When both hold complete chunks, response delivery pauses and the host retains unconsumed input.
A write completion submits the waiting buffer, recycles the returned one, and resumes delivery.
Verify authentication, declared length, FINAL, and the whole-ciphertext hash before committing plaintext.
After commit and reopen, the same operation reads and validates the package metadata.
Cancellation reserves the network ID until pending filesystem work and cleanup finish.
Admission failure returns STORAGE_FULL after discarding staging; callers can evict and retry.
Its completion callback receives the pinned reader and descriptors only after metadata validation.
Its PackageFile holds the pinned session and each blob's size and offset in the plaintext file.
Metadata reads reuse a download buffer, or acquire small pooled scratch on a cache hit.
No complete package payload is allocated.
The size table must account for the exact file length before the caller receives success.
package_file_read() reads a requested slice into a caller-owned buffer and clips it at the blob's end.
Only one read may be pending for a package; completion follows the filesystem callback contract.
package_file_close() releases the descriptors and closes the idle reader, unpinning on completion.
One PackageLoad remains attached to the network context throughout retrieval and metadata reads.
Cancellation uses that same ContextID until the final callback, with destination left empty until success.
The final callback reports failures after cleanup; rejected closes leave an ID for caller retry.
Post metadata supplies the owner and package key for network misses.
Feed pages and other small working state can stay in memory.

Browser hosts can use the [Origin Private File System](https://developer.mozilla.org/en-US/docs/Web/API/File_System_API/Origin_private_file_system).
Its asynchronous API fits these callbacks.
Closing a writable stream makes its changes readable, which motivates the seal boundary.
See the [File System Standard](https://fs.spec.whatwg.org/#api-filesystemfilehandle-createwritable).
Startup wiping and concrete storage adapters remain host implementation work.
