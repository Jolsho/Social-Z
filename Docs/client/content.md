# Client content

The content layer is supposed to hold useful content independently of its display.
A post can stay in a feed while its image or other content is fetched separately.
The same stored item can later be used by different views.

Data is kept separately from the entities used to display it.
A feed page holds fixed-size entries in one packed byte buffer.
An entry is found directly at its position multiplied by POST_SIZE.
This lets the client refer to entries without a separate allocation for each one.

## Posts

A post entry is metadata for one encrypted package.
It holds the originator, package hash, package key, local package label, and post number within the feed.
Creation time and blob count come from the package header after loading it.
Each entry occupies 136 bytes.
The [feed-page codec](feed.md) packs these entries within a page byte limit.
The feed's encryption under the user's data_key protects the retained package keys.

## Packages and blobs

The package contains the actual post data and its enclosed blobs.
Its [package codec](package.md) reads the header and size table from a verified plaintext file.
PackageFile retains a pinned reader and blob sizes and offsets.
Read enclosed payloads in bounded slices rather than allocating the entire package.
The whole cached package is evicted together, matching retrieval by its ciphertext hash.
Package remains an input for constructing and marshaling new content.
The post-data format and user-facing construction flow remain unfinished.
The node serves the encrypted package by its whole-blob hash without interpreting it.
A recipient recovers the package key from a voucher's encrypted subsection.
They retain that key with the post metadata rather than rebuilding the package under data_key.
Both author and recipients can keep the same encrypted package.

The client has a local ciphertext store indexed by hash.
The blob parser looks for an existing item before assigning storage.
The store and buffer pool manage the memory behind these items.
Packed feed data is wiped before replacement or destruction because it contains package keys.

## Where the code lives

feed/ holds PostView, FeedPage, Feed, the page codec, requests, and post publication.
package/ holds Package construction, the PackageFile result type, encoding, loading, and preparation.
FeedPage owns packed post storage, its size and capacity, and a page_number.
Feed owns a vector of loaded pages and tracks the current page number.
Its navigation functions are declared but not implemented yet.
account/ holds the account format, encryption, login, and header updates.
blob/ holds GET/PUT operations, memory-backed transfer assembly, and encrypted loading.
crypto/ holds symmetric encryption, encrypted-blob framing, and authenticated chunk reading.
memory/ holds the buffer pool and in-memory ciphertext store.
filesystem/ manages local file sessions and the plaintext file-cache index.
Feed and package encoding live beside their feature code in feed/ and package/.
account/login.c owns login requests and response handling.
networking/ owns request contexts, networking buffers, and dispatch.

## User data

Login sends one username request for the encrypted account header.
The response handler copies metadata and assembles incoming chunks through the blob parser.
Password decryption unlocks data_key, then authenticated header decryption recovers the signing seed and page references.
The password stays local.
See [login](login.md) for the bootstrap format and ownership rules.

Content uses generic blob retrieval, insertion, and deletion rather than post requests.
Feeds, packages, voucher lists, and permission lists are opaque blobs to the node.
The client interprets their contents after decryption.
Feed-page retrieval decrypts and validates a page before storing it in Feed.

## How content is represented

A post is a compact description of who published something and when.
Its package hash identifies the encrypted content rather than embedding it.
Fixed-size addressing lets layout code find an entry without an offset index.
The file cache provides package payloads behind a content hash.
The memory blob store still serves smaller feed/login responses.

The store has a memory limit and priority information for eviction.
That is meant to let the client retain useful content within a fixed budget.
Its assignment interface takes ownership of the stored bytes.
Callers need to account for that when returning network buffers to the pool.

## References

- [client/src/feed/post.h:17](../../client/src/feed/post.h#L17) defines the post field offsets.
- [client/src/package/package_codec.h](../../client/src/package/package_codec.h) defines the package header with creation time and blob count.
- [client/src/feed/feed_page.h](../../client/src/feed/feed_page.h) defines the page and direct post access.
- [client/src/feed/feed_page.c](../../client/src/feed/feed_page.c) appends entries and owns their storage.
- [client/src/feed/post_publish.c](../../client/src/feed/post_publish.c) uploads a package and its changed feed page.
- [client/src/package/package_load.c](../../client/src/package/package_load.c) retrieves package metadata and reads payload slices.
- [client/src/blob/blob_transfer.c:11](../../client/src/blob/blob_transfer.c#L11) parses a blob into the local store.
- [client/src/memory/store.h:23](../../client/src/memory/store.h#L23) defines the store's memory and priority state.
- [client/src/memory/store.h:40](../../client/src/memory/store.h#L40) documents ownership when assigning an item.
- [client/src/account/login.c](../../client/src/account/login.c) marshals the username request for encrypted account-header retrieval.
- [client/src/account/login.c](../../client/src/account/login.c) parses lookup replies and unlocks verified user data.

## TODO

- Define post-data contents and attachment references.
- Connect feed navigation and content loading to user actions.
- Implement node username lookup and account-header retrieval.
  See [login](login.md).
