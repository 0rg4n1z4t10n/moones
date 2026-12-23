//
// Created by Pedro Tôrres on 2024-11-23.
//

#ifndef MOONES_LUA_H
#define MOONES_LUA_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

// This header and lua.c don't depend on the Endpoint Security headers, so the
// bridge can be unit-tested without them. Messages are passed as
// `const es_message_t *` cast to `const void *`.

struct me_lua;

enum me_lua_kind {
    ME_LUA_KIND_NOTIFY = 0,      // NOTIFY message, nothing to answer
    ME_LUA_KIND_AUTH_RESULT = 1, // answer with es_respond_auth_result
    ME_LUA_KIND_AUTH_FLAGS = 2,  // answer with es_respond_flags_result
};

struct me_lua_response {
    enum me_lua_kind kind;
    uint32_t result;
    bool cache;
};

struct me_lua_settings {
    bool fallback_deny;  // moones.fallback == "deny"
    bool mute_self;      // moones.mute_self (default true)
    bool single_client;  // moones.single_client (default false)
};

// Loads the script. Unless allow_unsafe_file is set, the script must be a
// regular file owned by root and not writable by group or others, in
// directories with the same property (sticky directories excepted).
struct me_lua *me_lua_new(const char *filename, bool allow_unsafe_file);

void me_lua_delete(struct me_lua *lua);

void me_lua_settings(struct me_lua *lua, struct me_lua_settings *settings);

// Calls moones.events. On success the caller owns and frees *auth and
// *notify; each list is validated (0 <= type < ES_EVENT_TYPE_LAST, defined)
// and de-duplicated, and together they are not empty.
bool me_lua_events(struct me_lua *lua, uint32_t **auth, uint32_t *auth_count, uint32_t **notify, uint32_t *notify_count);

// Calls moones.handler for the message within budget_ns nanoseconds. On
// success *response holds a validated answer; on failure (script error,
// invalid answer, time or memory limit) it returns false and the caller
// applies the fallback.
bool me_lua_handler(struct me_lua *lua, const void *message, uint64_t budget_ns, struct me_lua_response *response);

// Monotonic clock in nanoseconds (same clock as mach_absolute_time on macOS).
uint64_t me_lua_now(void);

#endif	// MOONES_LUA_H
