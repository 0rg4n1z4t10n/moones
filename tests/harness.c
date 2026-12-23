//
// MoonES unit test harness.
//
// Usage: moones-test DIR
//
// For each DIR/NAME.cases.lua, loads DIR/NAME.lua as a MoonES script through
// src/lua.c and checks it against the cases. Case files run in a separate,
// unsandboxed LuaJIT state with the same FFI declarations as MoonES, after
// DIR/fixtures.lua, and build synthetic es_message_t values. No Endpoint
// Security entitlement, root or signature is needed.
//
// The harness also stands in for the libEndpointSecurity functions the
// prelude calls (es_exec_arg and friends), so it doesn't link the framework.
//

#include <dirent.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include <lauxlib.h>
#include <lualib.h>

// defined in src/lua.c (through tmp/cdef.h)
extern const char cdef_i[];
#include "../src/lua.h"  // src/lua.h, not LuaJIT's lua.h

#define EXPORT __attribute__((used, visibility("default")))

// Stand-ins for libEndpointSecurity -------------------------------------------

typedef struct {
    size_t length;
    const char *data;
} me_test_token_t;

#define ME_TEST_MAX_EXECS 32
#define ME_TEST_MAX_STRINGS 64

struct me_test_exec {
    const void *event;
    uint32_t argc, envc;
    me_test_token_t argv[ME_TEST_MAX_STRINGS];
    me_test_token_t env[ME_TEST_MAX_STRINGS];
    char *storage[2 * ME_TEST_MAX_STRINGS];
};

static struct me_test_exec me_test_execs[ME_TEST_MAX_EXECS];
static int me_test_exec_count;

static struct me_test_exec *me_test_find_exec(const void *event) {
    for (int i = 0; i < me_test_exec_count; ++i) {
        if (me_test_execs[i].event == event) {
            return &me_test_execs[i];
        }
    }
    return NULL;
}

EXPORT uint32_t es_exec_arg_count(const void *event) {
    struct me_test_exec *exec = me_test_find_exec(event);
    return exec ? exec->argc : 0;
}

EXPORT me_test_token_t es_exec_arg(const void *event, uint32_t index) {
    struct me_test_exec *exec = me_test_find_exec(event);
    if (!exec || index >= exec->argc) {
        (void) fprintf(stderr, "es_exec_arg called out of range: %u\n", index);
        abort();
    }
    return exec->argv[index];
}

EXPORT uint32_t es_exec_env_count(const void *event) {
    struct me_test_exec *exec = me_test_find_exec(event);
    return exec ? exec->envc : 0;
}

EXPORT me_test_token_t es_exec_env(const void *event, uint32_t index) {
    struct me_test_exec *exec = me_test_find_exec(event);
    if (!exec || index >= exec->envc) {
        (void) fprintf(stderr, "es_exec_env called out of range: %u\n", index);
        abort();
    }
    return exec->env[index];
}

EXPORT uint32_t es_exec_fd_count(const void *event) {
    (void) event;
    return 0;
}

EXPORT const void *es_exec_fd(const void *event, uint32_t index) {
    (void) event;
    (void) index;
    (void) fprintf(stderr, "es_exec_fd called with no fds\n");
    abort();
}

// harness.set_exec(address, {args...}, {env...})
static int me_test_set_exec(lua_State *L) {
    const void *event = (const void *) (uintptr_t) luaL_checknumber(L, 1);
    luaL_checktype(L, 2, LUA_TTABLE);
    luaL_checktype(L, 3, LUA_TTABLE);
    if (me_test_exec_count == ME_TEST_MAX_EXECS) {
        return luaL_error(L, "too many execs");
    }
    struct me_test_exec *exec = &me_test_execs[me_test_exec_count++];
    memset(exec, 0, sizeof *exec);
    exec->event = event;
    int k = 0;
    for (int which = 0; which < 2; ++which) {
        int index = 2 + which;
        size_t n = lua_objlen(L, index);
        if (n > ME_TEST_MAX_STRINGS) {
            return luaL_error(L, "too many strings");
        }
        for (size_t i = 0; i < n; ++i) {
            lua_rawgeti(L, index, (int) i + 1);
            size_t length = 0;
            const char *s = luaL_checklstring(L, -1, &length);
            char *copy = malloc(length + 1);
            memcpy(copy, s, length + 1);
            exec->storage[k++] = copy;
            me_test_token_t token = { length, copy };
            if (which == 0) {
                exec->argv[exec->argc++] = token;
            } else {
                exec->env[exec->envc++] = token;
            }
            lua_pop(L, 1);
        }
    }
    return 0;
}

static void me_test_reset_execs(void) {
    for (int i = 0; i < me_test_exec_count; ++i) {
        for (int k = 0; k < 2 * ME_TEST_MAX_STRINGS; ++k) {
            free(me_test_execs[i].storage[k]);
        }
    }
    me_test_exec_count = 0;
}

// Reporting --------------------------------------------------------------------

static int me_test_failures;
static int me_test_passes;

static void me_test_check(bool ok, const char *test, const char *what, const char *detail) {
    if (ok) {
        ++me_test_passes;
        (void) printf("ok - %s: %s\n", test, what);
    } else {
        ++me_test_failures;
        (void) printf("not ok - %s: %s%s%s\n", test, what, detail ? ": " : "", detail ? detail : "");
    }
}

static bool me_test_field_bool(lua_State *F, int index, const char *key, bool fallback) {
    lua_getfield(F, index, key);
    bool value = lua_isnil(F, -1) ? fallback : lua_toboolean(F, -1);
    lua_pop(F, 1);
    return value;
}

static lua_Number me_test_field_number(lua_State *F, int index, const char *key, lua_Number fallback) {
    lua_getfield(F, index, key);
    lua_Number value = lua_isnumber(F, -1) ? lua_tonumber(F, -1) : fallback;
    lua_pop(F, 1);
    return value;
}

static bool me_test_list_equals(lua_State *F, int index, const char *key, const uint32_t *list, uint32_t count) {
    lua_getfield(F, index, key);
    if (lua_isnil(F, -1)) {
        lua_pop(F, 1);
        return true;
    }
    bool ok = lua_objlen(F, -1) == count;
    for (uint32_t i = 0; ok && i < count; ++i) {
        lua_rawgeti(F, -1, (int) i + 1);
        ok = (uint32_t) lua_tonumber(F, -1) == list[i];
        lua_pop(F, 1);
    }
    lua_pop(F, 1);
    return ok;
}

// One test --------------------------------------------------------------------

static void me_test_run(const char *dir, const char *name) {
    char script[4096], cases[4096], fixtures[4096];
    (void) snprintf(script, sizeof script, "%s/%s.lua", dir, name);
    (void) snprintf(cases, sizeof cases, "%s/%s.cases.lua", dir, name);
    (void) snprintf(fixtures, sizeof fixtures, "%s/fixtures.lua", dir);

    lua_State *F = luaL_newstate();
    luaL_openlibs(F);

    // ffi with MoonES's declarations, and the harness API
    lua_getglobal(F, "require");
    lua_pushstring(F, "ffi");
    lua_call(F, 1, 1);
    lua_getfield(F, -1, "cdef");
    lua_pushstring(F, cdef_i);
    lua_call(F, 1, 0);
    lua_setglobal(F, "ffi");

    lua_newtable(F);
    lua_pushcfunction(F, me_test_set_exec);
    lua_setfield(F, -2, "set_exec");
    lua_pushstring(F, script);
    lua_setfield(F, -2, "script");
    lua_setglobal(F, "harness");

    if (luaL_dofile(F, fixtures) != 0 || luaL_loadfile(F, cases) != 0 || lua_pcall(F, 0, 1, 0) != 0) {
        me_test_check(false, name, "case file loads", lua_tostring(F, -1));
        lua_close(F);
        me_test_reset_execs();
        return;
    }
    int T = lua_gettop(F);

    bool unsafe = me_test_field_bool(F, T, "allow_unsafe_file", true);
    lua_getfield(F, T, "script");
    const char *script_path = lua_isstring(F, -1) ? lua_tostring(F, -1) : script;
    lua_pop(F, 1);

    bool expect_load = me_test_field_bool(F, T, "load", true);
    struct me_lua *lua = me_lua_new(script_path, unsafe);
    me_test_check((lua != NULL) == expect_load, name, expect_load ? "script loads" : "script is refused", NULL);
    if (!lua) {
        lua_close(F);
        me_test_reset_execs();
        return;
    }

    lua_getfield(F, T, "settings");
    if (lua_istable(F, -1)) {
        struct me_lua_settings settings;
        me_lua_settings(lua, &settings);
        int S = lua_gettop(F);
        bool ok = settings.fallback_deny == me_test_field_bool(F, S, "fallback_deny", false)
            && settings.mute_self == me_test_field_bool(F, S, "mute_self", true)
            && settings.single_client == me_test_field_bool(F, S, "single_client", false);
        me_test_check(ok, name, "settings", NULL);
    }
    lua_pop(F, 1);

    // "events" is one expectation; "events_sequence" is a list, one per call
    lua_getfield(F, T, "events_sequence");
    if (!lua_istable(F, -1)) {
        lua_pop(F, 1);
        lua_newtable(F);
        lua_getfield(F, T, "events");
        if (lua_istable(F, -1)) {
            lua_rawseti(F, -2, 1);
        } else {
            lua_pop(F, 1);
        }
    }
    {
        int Q = lua_gettop(F);
        size_t calls = lua_objlen(F, Q);
        for (size_t c = 1; c <= calls; ++c) {
            lua_rawgeti(F, Q, (int) c);
            int E = lua_gettop(F);
            char what[128];
            bool expect_ok = me_test_field_bool(F, E, "ok", true);
            uint32_t *auth = NULL, *notify = NULL, auth_count = 0, notify_count = 0;
            bool ok = me_lua_events(lua, &auth, &auth_count, &notify, &notify_count);
            (void) snprintf(what, sizeof what, "events call %zu %s", c, expect_ok ? "accepted" : "rejected");
            me_test_check(ok == expect_ok, name, what, NULL);
            if (ok && expect_ok) {
                me_test_check(me_test_list_equals(F, E, "auth", auth, auth_count), name, "AUTH events", NULL);
                me_test_check(me_test_list_equals(F, E, "notify", notify, notify_count), name, "NOTIFY events", NULL);
            }
            free(auth);
            free(notify);
            lua_pop(F, 1);
        }
    }
    lua_pop(F, 1);

    lua_getfield(F, T, "cases");
    if (lua_istable(F, -1)) {
        int C = lua_gettop(F);
        size_t n = lua_objlen(F, C);
        for (size_t i = 1; i <= n; ++i) {
            lua_rawgeti(F, C, (int) i);
            int K = lua_gettop(F);

            lua_getfield(F, K, "name");
            char label[512];
            (void) snprintf(label, sizeof label, "case %zu (%s)", i, lua_isstring(F, -1) ? lua_tostring(F, -1) : "?");
            lua_pop(F, 1);

            // the case may be a function, to build its message lazily
            lua_getfield(F, K, "message");
            if (lua_isfunction(F, -1)) {
                if (lua_pcall(F, 0, 1, 0) != 0) {
                    me_test_check(false, name, label, lua_tostring(F, -1));
                    lua_settop(F, K - 1);
                    continue;
                }
            }
            const void *message = (const void *) (uintptr_t) lua_tonumber(F, -1);
            lua_pop(F, 1);

            uint64_t budget_ns = (uint64_t) (me_test_field_number(F, K, "budget_ms", 2000) * 1e6);
            lua_Number max_ms = me_test_field_number(F, K, "max_ms", 0);

            struct me_lua_response response = { ME_LUA_KIND_NOTIFY, 0, false };
            int top = lua_gettop(F);
            uint64_t start = me_lua_now();
            bool ok = me_lua_handler(lua, message, budget_ns, &response);
            double elapsed_ms = (double) (me_lua_now() - start) / 1e6;
            (void) top;

            lua_getfield(F, K, "expect");
            int X = lua_gettop(F);
            bool expect_ok = me_test_field_bool(F, X, "ok", true);
            char detail[512];
            (void) snprintf(detail, sizeof detail, "ok=%d kind=%d result=0x%08x cache=%d in %.1f ms", ok, (int) response.kind, response.result, response.cache, elapsed_ms);
            bool pass = ok == expect_ok;
            if (pass && ok) {
                pass = (lua_Number) response.kind == me_test_field_number(F, X, "kind", response.kind)
                    && (lua_Number) response.result == me_test_field_number(F, X, "result", response.result)
                    && response.cache == me_test_field_bool(F, X, "cache", false);
            }
            if (pass && max_ms > 0) {
                pass = elapsed_ms <= max_ms;
            }
            me_test_check(pass, name, label, detail);
            lua_settop(F, K - 1);
        }
    }
    lua_pop(F, 1);

    me_lua_delete(lua);
    lua_close(F);
    me_test_reset_execs();
}

// Script file checks -----------------------------------------------------------

static void me_test_file_checks(void) {
    char path[] = "/tmp/moones-test-XXXXXX";
    int fd = mkstemp(path);
    if (fd < 0) {
        me_test_check(false, "file-checks", "mkstemp", NULL);
        return;
    }
    const char *body = "function moones.events() return { ES_EVENT_TYPE_NOTIFY_EXEC } end\nfunction moones.handler() end\n";
    (void) !write(fd, body, strlen(body));
    (void) close(fd);

    (void) chmod(path, 0666);
    struct me_lua *lua = me_lua_new(path, false);
    me_test_check(lua == NULL, "file-checks", "world-writable script is refused", NULL);
    me_lua_delete(lua);

    (void) chmod(path, 0644);
    lua = me_lua_new(path, false);
    if (geteuid() == 0) {
        // root-owned, 0644, in /tmp (sticky): accepted
        me_test_check(lua != NULL, "file-checks", "root-owned 0644 script is accepted", NULL);
    } else {
        me_test_check(lua == NULL, "file-checks", "script not owned by root is refused", NULL);
    }
    me_lua_delete(lua);

    lua = me_lua_new(path, true);
    me_test_check(lua != NULL, "file-checks", "--allow-unsafe-script loads it", NULL);
    me_lua_delete(lua);

    char link[] = "/tmp/moones-test-link-XXXXXX";
    int lfd = mkstemp(link);
    if (lfd >= 0) {
        (void) close(lfd);
        (void) unlink(link);
        if (symlink(path, link) == 0) {
            lua = me_lua_new(link, true);
            me_test_check(lua == NULL, "file-checks", "symlinked script is refused", NULL);
            me_lua_delete(lua);
            (void) unlink(link);
        }
    }
    (void) unlink(path);
}

int main(int argc, const char *argv[]) {
    if (argc != 2) {
        (void) fprintf(stderr, "usage: %s DIR\n", argv[0]);
        return 2;
    }
    const char *dir = argv[1];

    setvbuf(stdout, NULL, _IOLBF, 0);

    DIR *d = opendir(dir);
    if (!d) {
        perror("opendir");
        return 2;
    }
    char *names[256];
    int count = 0;
    for (struct dirent *entry; (entry = readdir(d)) != NULL;) {
        size_t length = strlen(entry->d_name);
        const char *suffix = ".cases.lua";
        size_t suffix_length = strlen(suffix);
        if (length > suffix_length && strcmp(entry->d_name + length - suffix_length, suffix) == 0 && count < 256) {
            names[count++] = strndup(entry->d_name, length - suffix_length);
        }
    }
    (void) closedir(d);

    // stable order
    for (int i = 0; i < count; ++i) {
        for (int j = i + 1; j < count; ++j) {
            if (strcmp(names[j], names[i]) < 0) {
                char *t = names[i];
                names[i] = names[j];
                names[j] = t;
            }
        }
    }

    for (int i = 0; i < count; ++i) {
        me_test_run(dir, names[i]);
        free(names[i]);
    }
    me_test_file_checks();

    (void) printf("%d passed, %d failed\n", me_test_passes, me_test_failures);
    return me_test_failures == 0 && me_test_passes > 0 ? 0 : 1;
}
