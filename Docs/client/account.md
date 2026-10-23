# Account header

The account header unlocks the user's identity and locates their private pages.
It contains the signing seed, data_key, contact-page indices, and inbox locator.
The password-derived key wraps data_key.
data_key encrypts the remaining header, private pages, and account data.
Post packages keep their own keys, retained in encrypted feed metadata.
Login retrieves and decrypts this header, then loads the encrypted feed directory and contact-page range.
Feed identities and page bounds belong to the feed directory, not the account header.

## Plaintext format

V1 starts with version:u16=1 and record_kind:u16=2.
Then come first_contact_page:u64 and current_contact_page:u64.
Next is inbox_head_locator:32 and signing_seed:32.
data_key remains in the in-memory AccountHeader but comes from the separate key envelope.
All integers use big-endian order.
The record is exactly 84 bytes.

The first contact-page index must be at most its current-page index.
The range is inclusive; zero and equal indices are accepted.
Only [0, 0] permits a missing contact page 0, representing a new account with no contacts.
Every other referenced contact page must exist and validate.
Page indices use the full u64 range.
The locator is copied as opaque bytes.
Checking that it resolves to a valid inbox remains separate work.

## Encryption and ownership

marshal_account_header() and parse_account_header() handle plaintext in caller-owned storage.
encrypt_account_header() wraps data_key with the password and encrypts the header with data_key.
rewrite_account_header() preserves the authenticated key envelope and encrypts updated fields without a password.
decrypt_account_header() authenticates it, validates page ranges, and recovers the signing identity.
The recovered public key must match the account key returned by username lookup.
Both the complete header and signing keys are installed only after success.
Failed calls leave outputs unchanged.
Borrowed inputs are never retained.
None of these functions allocate memory.
The password wrapper uses the general [buffer encryption](crypto.md) helper for its final record.

The encrypted blob is 238 bytes.
Its 113-byte password envelope contains a 64-byte KDF/header prefix and 49-byte encrypted data_key.
Its remaining 125 bytes contain a 24-byte stream header and 101-byte encrypted account record.
Both streams require a final authenticated record and bind the length-prefixed username.
The password envelope retains the bounded Argon2id profile.
Fresh creation generates a new salt and two stream headers.
Header rewrites retain the key envelope and generate only a new header stream.
The mutable header does not authenticate the replaceable key envelope as additional data.
This lets a password change replace the envelope without re-encrypting the header.
An envelope containing a different data_key cannot decrypt the header.
Temporary plaintext, derived unlock keys, and stream state are wiped after use.
See [login](login.md) for the envelope and network ownership rules.

Plaintext marshaling, parsing, encryption, and decryption live together in client/src/account/account.c.
Their declarations and AccountHeader type are private in client/src/account/account.h.
The host uses client_login() rather than calling these codecs directly.
The node stores encrypted blobs and does not interpret account-header fields.
Node username resolution and actual transport routing remain unfinished.

## Publishing updates

account_header_put() snapshots updated fields and preserves the logged-in key envelope.
It queues a signed blob PUT under BLAKE3("sz/account-header"), excluding the string terminator.
The normal blob locator combines that label with the owner's public key.
Username lookup resolves the owner and reads this fixed slot.
The existing uploader sends the account ciphertext unchanged and owns its pooled buffer.
The caller can release the proposed header after queuing.
blob_put_on_complete() reports acknowledgement, failure, or cancellation.
The caller installs updated account state only after acknowledgement.
This operation keeps the current identity and data_key; key rotation remains separate work.

## References

- [client/src/account/account.h:19](../../client/src/account/account.h#L19) defines the complete account header.
- [client/src/account/account.c](../../client/src/account/account.c) marshals the plaintext record.
- [client/src/account/account.c](../../client/src/account/account.c) parses and validates its fields.
- [client/src/account/account.c](../../client/src/account/account.c) wraps the key and supports password-free header rewrites.
- [client/src/account/account.c](../../client/src/account/account.c) decrypts it and verifies the recovered identity.
- [client/tests/account.c:9](../../client/tests/account.c#L9) checks exact plaintext bytes and borrowed-input lifetime.
- [client/tests/login.c](../../client/tests/login.c) checks encrypted retrieval and failure handling.
- [client/src/account/account_put.c](../../client/src/account/account_put.c) queues account-header updates.
- [client/tests/account_put.c](../../client/tests/account_put.c) checks signed uploads and resource cleanup.
