# Permissions

The shared Perm record carries identities, a public signed kind, an outer nonce, a FEED parent contact hash, encrypted data, and a signature.
Its wire codec and signature hash live in common.
The private feed fields belong to the client in client/src/permissions/permission_body.*.
These helpers are not part of the host API.

## Creating contact permissions

create_contact_permission() takes the giver's key pair and recipient public key.
It fills a CONTACT permission with a fresh nonce and signs its canonical hash.
It performs no allocation or network request.
contact_exchange_begin() persists the permission before registering hash_perm() through permissions_update().
Wait for APPLIED before offering the permission for network use.
See [contacts](contacts.md) for QR exchange and pending storage.

## Plaintext and encryption

The plaintext starts with version:u16=1 in big-endian order.
It continues with source_feed_id:32, destination_feed_id:32, and invitation_hash:32.
These fields occupy 98 bytes.
CONTACT permissions have no body and do not use the body helpers.
FEED permissions retain both feed identities and the invitation being accepted.

The 139-byte Perm.data contains a 24-byte secretstream header and a 115-byte final ciphertext record.
The record encrypts exactly the 98-byte layout, without padding.
Encryption reuses the existing buffer crypto helper, with a fresh stream header each time.
The outer eight-byte nonce identifies the permission; it is not the stream header.
The additional data is "sz/permission-body" without its terminator, followed by the permission's canonical 106-byte FEED public prefix.
That prefix contains giver, recipient, big-endian kind, outer nonce, and parent contact hash.
Changing those fields prevents body decryption as well as invalidating the outer signature.

## Calling the helpers

The caller derives a shared peer key and fills the permission's public fields and fresh outer nonce.
The FEED parent is the hash of the CONTACT permission that this giver issued to this holder.
Changing the relationship requires a fresh CONTACT permission; old FEED permissions retain their old parent.
Reply preparation uses the locally issued CONTACT hash as the parent.
Registration denies a parent that differs from the current issued CONTACT hash.
Reply acceptance also compares the parent with the current received CONTACT permission.
The invitation's private contact binding runs in the other direction and is checked separately.
encrypt_permission_body() encodes and encrypts into Perm.data without changing the other fields.
The caller then signs hash_perm() with the giver's signing key.
Re-encrypting a body requires signing the permission again.

On receipt, verify the expected identities and giver's signature before trusting its contents.
decrypt_permission_body() authenticates the final record, checks the version, and copies the fields into PermissionBody.
Both body helpers reject CONTACT permissions; those are signed directly.
Body decryption does not itself verify the outer signature or establish that a grant is registered.
Those checks belong to the receiving operation and node admission respectively.

Both helpers use bounded stack scratch, clear plaintext and crypto state, and return 0 or -1.
Failure leaves the caller's output unchanged.
No keys or borrowed inputs are retained, and no complete client or network context is needed.
Contact page codecs are in contacts/.
Recipient pages and their loading live in feed/.
Signed invitation helpers are described in [feed invitations](feed.md#feed-invitations).
Invitation exchange, reply acceptance, and admission remain to be connected.

## Registering and revoking hashes

permissions_update() submits either REQUEST_NEW_PERMISSIONS or REQUEST_REVOKE_PERMISSIONS.
It signs with the logged-in account and copies the supplied hashes into one pooled request buffer.
The caller may release or change its input hashes immediately after queuing.
client_poll() submits the request through the existing begin/write/end host hooks.
Batches must be nonempty and fit one networking pool buffer; larger lists must be split by the caller.
There is no separate grant or revoke operation struct.

Replies contain version:u16=1, the original request kind:u16, and status:u16.
HASH_BATCH_APPLIED confirms the entire batch; HASH_BATCH_REJECTED confirms no changes were applied.
Duplicate registration and revocation of already-absent hashes are successful no-ops.
The client checks the expected operation as well as the status before reporting success.
Completion reports CLIENT_PARSE_DONE for APPLIED and CLIENT_ERR otherwise, including transport failure and cancellation.
Immediate setup errors queue no callback.
Contact records are not changed automatically, and grants must not be offered before registration succeeds.
Node-side batch handling and the owner-scoped hash registry remain to be integrated.

## References

- [Permission body contract](../../client/src/permissions/permission_body.h) declares the private client interface.
- [Permission body implementation](../../client/src/permissions/permission_body.c) frames and encrypts the fields.
- [Body tests](../../client/tests/permission_body.c) check plaintext bytes, authentication, malformed fields, and output preservation.
- [Shared permission format](../common/README.md) describes the public record and signed hash.

- [Permission requests](../../client/src/permissions/permission_requests.h) declares registration and revocation.
