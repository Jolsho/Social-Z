# Client

The client is supposed to make the community's data usable to a person.
It turns posts and content into an interactive visual interface.
It should handle data retrieval without tying that interface to one platform.

The client is the user side of Social-Z.
It is written in C and built as the sz_client library.
Its public interface is in include/sz_client/client.h.

The Client structure brings the main pieces together.
It holds user keys, a Feed of loaded pages, a blob store, and reusable buffers.
It also holds network state and the visual world.

init_client(file_cache_budget) initializes the pool, cache, and networking with an empty Feed.
The host supplies its file-storage allowance in bytes after wiping the client file store.
destroy_client() releases those resources.
Rendering startup initializes the world separately.
Username/password login uses the existing request marshaler, begin/write/end host hooks, and response parser.
See [login](login.md) for the flow and buffer ownership rules.
Login and blob response parsers are enabled while the feed format is being repaired.

## Components

### [account](account.md)

Account format, encryption, login, and header updates live together in account/.
account.* handles the format and encryption; login.* retrieves and unlocks the header.
account_put.* publishes updated header fields through signed blob PUT.

### [feed](feed.md)

Post metadata views, packed FeedPage storage, and a Feed vector of loaded pages.
Feed navigation is still a placeholder.
Feed code is grouped in feed/: storage, post metadata, page encoding, requests, and publication.

### [package](package.md)

Construction, encoding, file-backed loading, and preparation for upload live together in package/.
package_file.h describes the completed file and blob descriptors.
package_load.* retrieves, validates, and exposes file contents.

### [permissions](permissions.md)

permission_body.* owns the private FEED permission fields and their encryption.
CONTACT permissions have no encrypted body.
Shared permission kinds, wire encoding, and signed hashes remain in common.

### [contacts](contacts.md)

contacts/ owns contact storage, public-key and name lookup, and plaintext page codecs.
contact_page_requests.* fetches and decrypts numbered pages into a caller-owned list.
Login stages the account's contact-page range before installing contacts alongside keys and feeds.

### [inbox](inbox.md)

inbox/ owns separate loaded collections for messages and automatic-delivery vouchers, with paged network fetching.
Pages and messages are newest first; loading and unloading pages is explicit.
The message inbox holds invitations and replies until their block expires.
Validation, key unwrapping, and application are separate from receiving either kind of page.

### blob

blob_get.* submits GET requests; blob_put.* handles uploads and shared sending mechanics.
blob_transfer.* assembles and hash-checks incoming ciphertext in the memory cache.
encrypted_blob_load.* connects transfer processing to decryption and plaintext staging.

### [crypto](crypto.md)

crypto.* handles symmetric stream encryption.
encrypted_blob.* defines stored-blob framing; encrypted_blob_reader.* reads authenticated chunks.
Account encoding lives with login and updates in account/account.*.
Package encoding lives in package/package_codec.* beside package construction and loading.
Feed-page encoding lives beside its storage and request code in feed/feed_page_codec.*.
The node receives encrypted blobs and does not interpret these fields.

### [networking](networking.md)

Request contexts, connection state, and response dispatch.
account/login.c coordinates login, prepares its requests, and handles its replies.
common/src/requests contains shared request formats, starting with account retrieval.
networking/networker.c handles returned send buffers independently of login replies.

### [world](world.md)

Input, camera state, entities, and spatial queries.

### [rendering](rendering.md)

Rendering commands and an interface for graphics backends.

### memory

buffers.* implements the reusable client buffer pool.
store.* manages the in-memory ciphertext cache; store_internal.h holds its private priority-queue details.
The plaintext file cache and asynchronous file sessions remain in filesystem/.

### math

Vectors, rays, bounding boxes, and other geometry helpers.

The intended frame loop updates the world and then renders it.
A host application supplies input and the platform integration.
The public API also sketches integration with JavaScript.

## How the pieces fit

Network responses first become data in the feed or blob store.
The world decides which items need interactive entities.
Rendering then turns the visible entities into graphics work.
The next input update can change focus, scroll position, or view state.

This separates the data a person has from the data currently on screen.
It also leaves sending and graphics integration to the host platform.

## References

- [client/src/client.h:30](../../client/src/client.h#L30) defines the shared Client state.
- [client/src/client.c:13](../../client/src/client.c#L13) initializes core client state.
- [client/src/client.c:30](../../client/src/client.c#L30) releases owned client resources.
- [client/src/wrld/wrld.c:11](../../client/src/wrld/wrld.c#L11) initializes the world before the frame loop.
- [client/include/sz_client/client.h:43](../../client/include/sz_client/client.h#L43) describes the host sending interface.

## TODO

- Implement the missing BVH initializer before running the rendering startup path.
  [client/src/wrld/bvh/bvh.h:42](../../client/src/wrld/bvh/bvh.h#L42)

- Complete the path from feed data to visible entities.
  [client/src/wrld/wrld.c:170](../../client/src/wrld/wrld.c#L170)

- Connect the world to frame rendering.
  [client/src/wrld/wrld.c:20](../../client/src/wrld/wrld.c#L20)
