# Buffer encryption

The crypto helper encrypts bytes without interpreting their contents.
An account header, feed page, or delivery package can use the same operations.
The caller chooses the key and marshals the plaintext first.
Password derivation remains in the account codec.
Client encryption code lives together in client/src/crypto/.
crypto.* handles stream primitives; encrypted_blob.* adds the stored-blob envelope and chunk framing.
encrypted_blob_reader.* reconstructs and decrypts chunks from incoming slices.
Identity and signature helpers remain in common/src/crypto/.

## In-place records

crypt_init_encrypt() starts a stream and writes its 24-byte header.
crypt_init_decrypt() starts the matching reader with that header and key.
encrypt() and decrypt() process one record inside a caller-owned Buffer.
They update its size and never allocate memory.
The buffer pointer and capacity stay unchanged.

A plaintext record is at most 64 KiB.
Encryption requires 17 additional bytes in the buffer.
Callers reserve that space before calling the helper.
Callers also store the stream header, frame record lengths, and provide authenticated additional data.
The account header retains its existing password envelope and username binding.
encrypted_blob.* supplies the stored-blob envelope and chunk framing.

One context can process many records for a large blob.
Use final=false for intermediate records and final=true for the last one.
Transport chunks do not define these encrypted record boundaries.
A complete stream requires successful authentication of its final record.
Successful final records wipe and close the context.
crypt_clear() wipes an unfinished context when aborting an operation.

blob_encrypt_in_place() prepares a complete in-memory blob using these same bounded chunks.
The caller reserves encrypted_blob_size() bytes in its existing allocation.
Plaintext moves behind the framing space, then each chunk encrypts forward without overwriting unread bytes.
The function returns the whole ciphertext hash without allocating another complete buffer.
File-backed package preparation remains the path for large package payloads.

## Ownership and failure

Borrowed network or cached bytes must be copied into owned working storage before in-place decryption.
Additional data must stay outside the working buffer and context.
Invalid arguments or insufficient capacity leave the buffer unchanged.
Authentication failure or an unexpected record tag wipes the record and closes the context.
The buffer size becomes zero on those failures.
The caller must not install a page until decryption and plaintext parsing both succeed.

## References

- [client/src/crypto/crypto.h](../../client/src/crypto/crypto.h) defines the private context and buffer contract.
- [client/src/crypto/crypto.c](../../client/src/crypto/crypto.c) handles in-place records and state cleanup.
- [client/src/crypto/encrypted_blob.c](../../client/src/crypto/encrypted_blob.c) frames encrypted blobs and chunks.
- [client/src/crypto/encrypted_blob_reader.c](../../client/src/crypto/encrypted_blob_reader.c) reads fragmented encrypted chunks.
- [client/src/account/account.c](../../client/src/account/account.c) uses the helper after local password derivation.
- [client/src/permissions/permission_body.c](../../client/src/permissions/permission_body.c) encrypts private permission fields using a supplied shared peer key.
- [client/tests/crypto.c](../../client/tests/crypto.c) checks capacities, exact overlap, tampering, record order, and feed codec reuse.
- [libsodium secretstream](https://doc.libsodium.org/secret-key_cryptography/secretstream) describes the underlying stream primitive.
