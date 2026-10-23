# Permission bodies

The shared Perm record carries identities, a public signed kind, an outer nonce, encrypted data, and a signature.
Its wire codec and signature hash live in common.
The private feed fields belong to the client in client/src/permissions/permission_body.*.
These helpers are not part of the host API.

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
The additional data is "sz/permission-body" without its terminator, followed by the permission's canonical 74-byte public prefix.
That prefix contains giver, recipient, big-endian kind, and outer nonce.
Changing those fields prevents body decryption as well as invalidating the outer signature.

## Calling the helpers

The caller derives a shared peer key and fills the permission's public fields and fresh outer nonce.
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
Network loading, recipient pages, invitation exchange, and admission remain to be connected.

## References

- [Permission body contract](../../client/src/permissions/permission_body.h) declares the private client interface.
- [Permission body implementation](../../client/src/permissions/permission_body.c) frames and encrypts the fields.
- [Body tests](../../client/tests/permission_body.c) check plaintext bytes, authentication, malformed fields, and output preservation.
- [Shared permission format](../common/README.md) describes the public record and signed hash.
