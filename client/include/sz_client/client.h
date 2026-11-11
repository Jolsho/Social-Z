
/*
 * Copyright (c) 2026 Jolsho
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#pragma once
#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif


// OUTPUT CODES
#define CLIENT_PARSE_DONE   1
#define CLIENT_OK           0
#define CLIENT_ERR          -1
#define CLIENT_CONN_BUSY    -2
#define CLIENT_SMALL_BUFFER -3
#define CLIENT_INVALID_ID   -4
#define CLIENT_NOT_FOUND    -5 // Explicit terminal GET miss, distinct from request failure.
#define CLIENT_DENIED       -6 // Explicit node denial, expired invitation, or invalid contact relationship.
#define CLIENT_OUTBOX_FULL  -7 // Our node could not admit a complete outgoing voucher batch.
#define CLIENT_PENDING      -8 // Terminal lookup: the node is still fetching this owner-scoped blob.


/// THE ROOT OF ALL EVIL
struct Client;
// Initializes core client state; rendering startup is separate.
// The host wipes its file store first and chooses a plaintext file budget in bytes.
// This budget limits retained files, not RAM; temporary staging needs separate host space.
struct Client* init_client(uint64_t file_cache_budget);
void destroy_client(struct Client* cli);

// Deliver one ready storage completion and check one outgoing network context.
// Advance even when waiting for the host. Never wait for network I/O.
// True means storage work or outgoing contexts remain, including pending host calls.
// Call after host events, independently of rendering, on the same thread.
bool client_poll(struct Client* cli);


/// An ID for an abstraction over a connection.
typedef int16_t ContextID;


// Login copies the password locally. A fresh client is required to switch accounts.
// After account unlock, client_poll fetches the directory and inclusive contact-page range.
// One ContextID is reused; CLIENT_PARSE_DONE ends each reply, not necessarily the whole login.
// client_is_logged_in becomes true only after all account state has been installed.
int client_login(struct Client* cli, const char* username,
    const uint8_t* password, size_t password_size, ContextID* id);
int client_cancel_login(struct Client* cli);
bool client_is_logged_in(const struct Client* cli);
int client_get_public_key(const struct Client* cli, uint8_t public_key[32]);

/// Buffer is used as a reference to WASM buffers.
/// They represent ownership of a block of memory.
struct Buffer;
// Return the original outgoing buffer once the host no longer needs its bytes.
// A response does not release the outgoing buffer.
// Return outstanding buffers before destroying the client.
void client_return_buffer(struct Client* cli, struct Buffer* buff);


// Host hooks return CLIENT_OK when accepted, CLIENT_ERR on immediate failure.
// begin opens one logical request; writes append bytes; end closes its body.
// begin/write must not deliver responses or call client_request_failed.
// end may deliver a response synchronously; otherwise the host supplies it later.
extern int request_begin(struct Client* cli, ContextID id);
extern int request_write(struct Client* cli, ContextID id, struct Buffer* buff);
extern int request_end(struct Client* cli, ContextID id);

// A successful write retains the original buffer until client_return_buffer.
// A failed write retains nothing. Only one buffer per context may be outstanding.
// end may be called while that buffer is retained; it must follow its bytes.
// An accepted end returns CLIENT_OK even if a synchronous response fails parsing.
// An operation may reuse its ContextID for another begin/write/end after a terminal reply.
// The core waits for the previous outgoing buffer to return before beginning that request.

// Abort stops further delivery for this context. It may return the send buffer,
// or retain it until later, but must not deliver responses or failure callbacks.
extern void request_abort(struct Client* cli, ContextID id);
int client_cancel_request(struct Client* cli, ContextID id);

// Report a later transport failure after stopping further delivery for this context.
// Failure cleans operation state; the host must still return any retained buffer.
int client_request_failed(struct Client* cli, ContextID id);


// These host hooks control response delivery for one context, even on a shared connection.
// Pause stops further delivery immediately. Retain the current slice's unconsumed remainder.
// Resume schedules delivery again; neither hook may synchronously reenter the parser.
// Native hosts can stop reading; streaming Fetch hosts can stop pulling response chunks.
extern void response_pause(struct Client* cli, ContextID id);
extern void response_resume(struct Client* cli, ContextID id);

// bytes are borrowed only for this call. consumed is required and reports accepted bytes.
// On CLIENT_OK, retain bytes[consumed..size) and redeliver them after response_resume.
// Partial consumption requires the handler to pause before returning; full consumption may pause too.
// On completion or error, discard any remainder and stop delivery for this request.
// CLIENT_NOT_FOUND and CLIENT_PENDING end a GET without data; they are not transport failures.
// A later request_begin with the same ContextID starts a new delivery lifetime.
// Cancel/failure remain valid while paused; abort discards retained response bytes.
int client_parse_response(
    struct Client* cli, ContextID id, uint8_t* bytes,
    uint64_t size, uint64_t* consumed
);


/* INPUT */
struct InputState;
void input_set_mouse_pos_n_scroll(struct InputState*, int x, int y, float wheel);
void input_press_mouse_btn(struct InputState*, uint8_t key);
void input_release_mouse_btn(struct InputState*, uint8_t key);
void input_press_key(struct InputState*, uint8_t key);
void input_release_key(struct InputState*, uint8_t key);
void input_reset(struct InputState*);


/* UI STATE & RENDERER */
void client_set_input_state(struct Client*, struct InputState*);
bool client_update_wrld(struct Client*);
void client_render_frame(struct Client*);

/*
 *      JS IMPLEMENTATION
 *      -------------------
 *
 *      client = init_client(file_cache_budget);
 *
 *      function continue() {
 *
 *          client_set_input(client, x, y, keys, keys_len);
 *
 *          client_update_state(client)
 *
 *          client_render_frame(client);
 *      
 *          requestAnimationFrame(continue) 
 *      }
 *      continue();
*/


#ifdef __cplusplus
}
#endif
