# Login

Login retrieves the encrypted account header rather than asking the node to check a password.
The username identifies the account.
Authenticated decryption unlocks its signing seed, data_key, and private page references.
The password-derived key protects data_key, which decrypts the remaining header.
data_key protects owner-managed pages and private account data.
Post packages have their own keys retained in encrypted feed metadata.

## Host interface

The host implements the request_begin(), request_write(), and request_end() hooks.
Call client_login() with the username, password bytes, their length, and an output ContextID.
The client copies the password into its pool.
login_send_request() in account/login.c uses marshal_account_request() and sends one username request.
The request uses the context's send buffer.
login.c coordinates sending, credentials, and cancellation.
The send hook receives that buffer with ownership of its pooled bytes.
Return the original buffer through client_return_buffer() after sending or copying those bytes.
The descriptor stays in the client's existing send-buffer array.
It must not be freed by the host.
Return all outstanding buffers before destroying the client.
A failed send can call client_cancel_login().

Pass replies to client_parse_response() with the supplied ContextID.
login_handle_response() in account/login.c parses response metadata through parse_account_response_metadata().
Incoming response memory is borrowed only during parsing.
The account response is assembled in a fixed client-owned buffer across arbitrary slices.
Replies may arrive synchronously or asynchronously.
The node resolves the username and sends metadata followed by the encrypted header bytes.
The account response can finish before its outgoing buffer is returned.
After unlocking the header, login wipes the password and stages the recovered account and keys.
client_poll() sends a directory blob GET on the same ContextID once the host returns the previous buffer.
Each follow-up GET reads the shared status, hash, and size before streaming ciphertext into the page reader.
The client verifies the ciphertext hash and final encryption tag before using the page.
The client decrypts and stages the directory, then fetches contact pages from first_contact_page through current_contact_page, inclusively.
Each page uses the same context and data_key; the reader and plaintext allocation are reused between pages.
Plaintext storage uses an available pooled buffer first, with heap fallback when necessary.
After the contact pages, login fetches the fixed pending-contact-permissions blob.
A missing pending blob means an empty list; malformed contents fail login.
Completed contacts identify leftover pending records by their exact issued permission hash.
Only after all of this validates are account state, feeds, contacts, and pending permissions installed together.
An explicit directory BLOB_GET_NOT_FOUND response stages an empty feed collection for a new account.
This response is accepted only before any directory bytes arrive.
Login does not save an empty directory; first-feed creation will do that.
For the contact range [0, 0], an explicit missing page 0 means no contacts yet.
Missing pages elsewhere in the range fail login.
A PENDING blob lookup returns CLIENT_PENDING and discards staged login state; it never supplies an empty default.
Wrong page numbers, duplicate contacts, invalid grants, decryption failure, or cancellation discard all staged state and leave the client locked.
Cancellation and completion reserve a context until its host-held buffer is returned.

CLIENT_OK means more work is pending.
CLIENT_PARSE_DONE ends the current response.
The account, directory, and intermediate contact responses return it before the next request begins.
Use client_is_logged_in() to distinguish completed login from that intermediate step.
Failures close the login context without installing account keys.
client_is_logged_in() and client_get_public_key() expose the resulting public state.
client_cancel_login() wipes the pending password and releases partial retrieval state.
Shutdown also wipes pending passwords and retained account keys.
Use a fresh client to switch accounts.

## Bootstrap messages

Fixed integers below use big-endian encoding.
These are login request bodies for the host to route through its transport.
The generic node operation framing is still separate work.

Account request: version:u16=1, operation:u16=1, username_length:u16, username bytes.
Response metadata: version:u16=1, operation:u16=1, account_key:32, blob_hash:32, node_peer_key:32, blob_size:u32.
The metadata is exactly 104 bytes and requires blob_size=238.
The raw encrypted header follows immediately, for a total response body of 342 bytes.
Successful login retains the node peer key for vouchers served by that node.
The client checks the ciphertext hash before attempting to decrypt the header.

Usernames are passed through unchanged and limited to 64 bytes.
Passwords are between 1 and 1024 bytes.
The resolver remains responsible for username normalization, uniqueness, registration, and home-node routing.

## Encrypted account header

The 238-byte account blob contains two independent final secretstream records.
The first wraps data_key under the password-derived key.
Its 64-byte public header contains version:u16=1, suite:u16=1, Argon2id algorithm:u32, passes:u32, memory_bytes:u64.
Then come salt:16, stream_header:24, and ciphertext_length:u32=49.
A 49-byte encrypted data_key follows, completing the 113-byte key envelope.
V1 accepts only Argon2id 1.3 with two passes and 64 MiB.
Unsupported parameters are rejected before password derivation.
The public header and length-prefixed username are authenticated additional data.

The second stream contains a 24-byte header and 101-byte ciphertext encrypted with data_key.
Its authenticated additional data is that stream header and the length-prefixed username.
Its 84-byte plaintext contains version:u16=1, record_kind:u16=2, contact-page indices, inbox locator, and signing_seed.
See [account header](account.md) for the exact field order.
The recovered signing identity must match the response's account key before login succeeds.
Plaintext, derived unlock keys, and stream state are wiped after decoding.
Login streams its page replies into plaintext staging without adding ciphertext to the blob cache.

Login retains the username and encrypted key envelope alongside the unlocked account state.
rewrite_account_header() copies that envelope unchanged and encrypts updated fields with data_key.
It needs no password and does not publish the result.
The pending login password is wiped during cleanup.
Changing a password can replace only the key envelope while preserving the header ciphertext.
account_header_put() publishes updated fields through a signed blob PUT.
Password-change publication remains separate work.

## Remaining work

Implement the node-side username resolver and bounded pre-login access policy.
Connect the bootstrap bodies to the node-side resolver and operation framing.
Add protected local credential storage and password-change publication.
Registration, recovery, inbox retrieval, and contact mutations remain unfinished.
Password encryption and plaintext interpretation live together in client/src/account/account.c.
client/src/account/login.c coordinates requests, responses, and cancellation.
Shared username request and response metadata helpers live in common/src/requests/requests.c.
Their public declarations live in common/include/sz_common/requests/requests.h.
parse_request() validates the request identifier and copies fields into the node caller's Request.
marshal_account_response_metadata() writes the node's account key, blob hash, and blob size.
Common does not decrypt the account header or manage login state.
The client checks its expected encrypted header size after decoding metadata.
The node handler still needs to connect these helpers to account lookup and blob retrieval.
The stream encryption follows the [libsodium secretstream API](https://doc.libsodium.org/secret-key_cryptography/secretstream).
