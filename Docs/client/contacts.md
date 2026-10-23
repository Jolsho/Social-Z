# Contacts

Contacts are an account-wide list for choosing people to invite.
They are separate from each feed's recipient list.
A contact contains their public key, the CONTACT permission they gave us, the hash of our CONTACT grant to them, our issued FEED hashes, and a local display name.
Full FEED permissions received belong in feed recipient lists.

## Storage and lookup

ContactList owns a flat array sorted by public key.
Each Contact owns its name and issued feed hash array.
Its in-memory page_number comes from the page header and stays with it when the array is sorted.
Individual encoded contact entries do not repeat the page number.
Destroying the list releases those allocations.
Lookup results borrow the list and must not survive an append that reallocates or sorts it.

Public-key lookup uses binary search.
Name lookup scans for a literal, case-sensitive UTF-8 substring and returns its index.
Pass the previous match's index plus one to continue searching.
Case folding and language-specific search are not implemented.
Names may be empty or duplicated and are limited to 64 UTF-8 bytes without embedded NULs.
Stored names contain only their actual bytes; decoded names have an extra NUL terminator for local use.

## Plaintext pages

contact_page_codec.* handles plaintext, without fetching, encryption, or signature verification.
The page header is version:u16=1, kind:u16=5, page_number:u64, count:u32.
Integers use big-endian encoding.
Each entry contains key:32, received CONTACT permission:138, issued CONTACT hash:32, issued FEED count:u32, issued FEED hashes, name_length:u8, and name bytes.
That costs 207 bytes plus the name and 32 bytes per issued FEED hash.
Pages have variable byte lengths and can grow when a contact changes.
The codec imposes no fixed 64 KiB page limit.

marshal_contact_page() selects every contact belonging to the requested page, regardless of array position.
The caller provides enough output capacity; insufficient capacity leaves the buffer unchanged.
Page assignment, splitting, merging, and upload remain outside the codec.
parse_contact_page() appends one page to the loaded list and sorts the combined contacts.
It rejects malformed lengths, invalid UTF-8, duplicate keys, and received grants with the wrong giver, recipient, or kind.
Failed parsing leaves the existing list unchanged.
Successful parsing copies the input; the caller may immediately release its page buffer.

## Retrieval

contact_page_get() requests the logged-in owner's numbered page under BLAKE3("sz/contact-page" || page_number:u64 big-endian).
The label excludes the string terminator; owner scoping is supplied by the existing blob request.
The response uses existing blob hash verification and incremental decryption with data_key.
Authenticated plaintext chunks accumulate in owned heap storage because a page can exceed pool buffers.
The existing ciphertext cache budget still bounds the download.
Only after hash and final-tag verification does the operation check the requested page number and append parsed contacts.
Failed, canceled, malformed, or missing responses leave the destination list unchanged.
A missing page reports CLIENT_NOT_FOUND; it is not silently treated as an empty list.
The caller keeps the destination list alive until completion and can release the host response bytes after each parser call.
Decoded names and hashes remain owned by the destination list after the request finishes.

Contact lists are not yet installed in Client or loaded during login.
Contact-page uploads and account page-range metadata remain unfinished.
The operations that register, exchange, and revoke permissions remain separate integration work.

## References

- [Structures and lookup](../../client/src/contacts/contacts.h)
- [Page codec contract](../../client/src/contacts/contact_page_codec.h)
- [Codec implementation](../../client/src/contacts/contact_page_codec.c)
- [Contact tests](../../client/tests/contacts.c)

- [Page retrieval](../../client/src/contacts/contact_page_requests.h)
