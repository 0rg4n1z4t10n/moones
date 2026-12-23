//
// Created by Pedro Tôrres on 2024-11-23.
//

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include <lauxlib.h>
#include <luajit.h>
#include <lualib.h>

#include "cdef.h"
#include "prelude.h"

#include "lua.h"

// Time allowed for loading the script and for moones.events.
#define ME_SETUP_BUDGET_NS (10ull * 1000 * 1000 * 1000)

// Time allowed for a NOTIFY handler call.
#define ME_NOTIFY_BUDGET_NS (5ull * 1000 * 1000 * 1000)

// Memory a script may hold, in KiB.
#define ME_MEMORY_LIMIT_KB (512 * 1024)

// Instructions between two checks of the time and memory limits.
#define ME_HOOK_COUNT 1000

// Largest script accepted, in bytes.
#define ME_SCRIPT_LIMIT (16 * 1024 * 1024)

struct me_lua {
    lua_State *state;
    const void *message;
    int internals;           // registry reference to the prelude's table
    uint64_t deadline_ns;    // me_lua_now() value after which the hook aborts
    const char *abort;       // why the hook aborted, or NULL
    struct me_lua_settings settings;
    uint64_t report_window;  // start of the current second of error reports
    unsigned reports;        // reports printed in it
    unsigned suppressed;     // reports dropped in it
};

// Error reports printed per second at most, so logging can't eat deadlines.
#define ME_REPORTS_PER_SECOND 10

static char me_lua_key;

uint64_t me_lua_now(void) {
#ifdef __APPLE__
    return clock_gettime_nsec_np(CLOCK_UPTIME_RAW);
#else
    struct timespec ts;
    (void) clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t) ts.tv_sec * 1000000000ull + (uint64_t) ts.tv_nsec;
#endif
}

static struct me_lua *me_lua_from_state(lua_State *L) {
    lua_pushlightuserdata(L, &me_lua_key);
    lua_rawget(L, LUA_REGISTRYINDEX);
    struct me_lua *lua = lua_touserdata(L, -1);
    lua_pop(L, 1);
    return lua;
}

// Aborts the running script once the deadline passes or memory runs over.
// The prelude's pcall/xpcall/coroutine wrappers rethrow, so a script can't
// swallow the abort.
static void me_lua_hook(lua_State *L, lua_Debug *ar) {
    (void) ar;
    struct me_lua *lua = me_lua_from_state(L);
    if (!lua) {
        return;
    }
    if (!lua->abort && me_lua_now() > lua->deadline_ns) {
        lua->abort = "deadline exceeded";
    }
    if (!lua->abort && lua_gc(L, LUA_GCCOUNT, 0) > ME_MEMORY_LIMIT_KB) {
        lua->abort = "memory limit exceeded";
    }
    if (lua->abort) {
        (void) luaL_error(L, "moones: %s", lua->abort);
    }
}

// internals.aborted(): whether the hook aborted the current call
static int me_lua_aborted(lua_State *L) {
    struct me_lua *lua = me_lua_from_state(L);
    lua_pushboolean(L, lua && lua->abort != NULL);
    return 1;
}

static void me_lua_arm(struct me_lua *lua, uint64_t budget_ns) {
    uint64_t now = me_lua_now();
    lua->deadline_ns = budget_ns > UINT64_MAX - now ? UINT64_MAX : now + budget_ns;
    lua->abort = NULL;
}

static void me_lua_report(lua_State *L, const char *what) {
    struct me_lua *lua = me_lua_from_state(L);
    if (lua) {
        uint64_t now = me_lua_now();
        if (now - lua->report_window >= 1000000000ull) {
            if (lua->suppressed) {
                (void) fprintf(stderr, "(%u more errors not shown)\n", lua->suppressed);
            }
            lua->report_window = now;
            lua->reports = 0;
            lua->suppressed = 0;
        }
        if (lua->reports >= ME_REPORTS_PER_SECOND) {
            ++lua->suppressed;
            return;
        }
        ++lua->reports;
    }
    const char *message = lua_tostring(L, -1);
    (void) fprintf(stderr, "%s: %s\n", what, message ? message : "(error object is not a string)");
}

// Pushes internals[name].
static void me_lua_internal(struct me_lua *lua, const char *name) {
    lua_rawgeti(lua->state, LUA_REGISTRYINDEX, lua->internals);
    lua_getfield(lua->state, -1, name);
    lua_remove(lua->state, -2);
}

// Calls the function below the nargs arguments on top of the stack, with a
// traceback handler if asked. Leaves nresults or the error on the stack.
static int me_lua_call(struct me_lua *lua, int nargs, int nresults, bool traceback) {
    lua_State *L = lua->state;
    if (!traceback) {
        return lua_pcall(L, nargs, nresults, 0);
    }
    int base = lua_gettop(L) - nargs;
    me_lua_internal(lua, "traceback");
    lua_insert(L, base);
    int status = lua_pcall(L, nargs, nresults, base);
    lua_remove(L, base);
    return status;
}

static bool me_lua_check_file(int fd, const char *filename) {
    struct stat st;
    if (fstat(fd, &st) != 0) {
        (void) fprintf(stderr, "fstat(%s) failed: %s\n", filename, strerror(errno));
        return false;
    }
    if (!S_ISREG(st.st_mode)) {
        (void) fprintf(stderr, "%s is not a regular file\n", filename);
        return false;
    }
    if (st.st_uid != 0 || (st.st_mode & (S_IWGRP | S_IWOTH))) {
        (void) fprintf(stderr, "%s must be owned by root and not writable by group or others (sudo chown root:wheel and sudo chmod 644 it), or pass --allow-unsafe-script\n", filename);
        return false;
    }

    // every directory up to / must be safe too, or someone could swap the file
    char resolved[PATH_MAX];
    if (!realpath(filename, resolved)) {
        (void) fprintf(stderr, "realpath(%s) failed: %s\n", filename, strerror(errno));
        return false;
    }
    for (char *slash = strrchr(resolved, '/'); slash; slash = strrchr(resolved, '/')) {
        if (slash == resolved) {
            slash[1] = '\0';
        } else {
            *slash = '\0';
        }
        struct stat dir;
        if (stat(resolved, &dir) != 0) {
            (void) fprintf(stderr, "stat(%s) failed: %s\n", resolved, strerror(errno));
            return false;
        }
        bool writable_by_others = (dir.st_mode & (S_IWGRP | S_IWOTH)) && !(dir.st_mode & S_ISVTX);
        if (dir.st_uid != 0 || writable_by_others) {
            (void) fprintf(stderr, "%s is in %s, which must be owned by root and not writable by group or others, or pass --allow-unsafe-script\n", filename, resolved);
            return false;
        }
        if (slash == resolved) {
            break;
        }
    }
    return true;
}

// Reads the script through one descriptor, so the checked file is the one loaded.
static char *me_lua_read_script(const char *filename, bool allow_unsafe_file, size_t *size) {
    int fd = open(filename, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        (void) fprintf(stderr, "open(%s) failed: %s\n", filename, strerror(errno));
        return NULL;
    }

    char *buffer = NULL;
    if (!allow_unsafe_file && !me_lua_check_file(fd, filename)) {
        goto EXIT;
    }

    size_t capacity = 64 * 1024, length = 0;
    buffer = malloc(capacity);
    if (!buffer) {
        perror("malloc failed");
        goto EXIT;
    }
    for (;;) {
        if (length == capacity) {
            if (capacity >= ME_SCRIPT_LIMIT) {
                (void) fprintf(stderr, "%s is larger than %d bytes\n", filename, ME_SCRIPT_LIMIT);
                free(buffer);
                buffer = NULL;
                goto EXIT;
            }
            capacity *= 2;
            char *bigger = realloc(buffer, capacity);
            if (!bigger) {
                perror("realloc failed");
                free(buffer);
                buffer = NULL;
                goto EXIT;
            }
            buffer = bigger;
        }
        ssize_t n = read(fd, buffer + length, capacity - length);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            (void) fprintf(stderr, "read(%s) failed: %s\n", filename, strerror(errno));
            free(buffer);
            buffer = NULL;
            goto EXIT;
        }
        if (n == 0) {
            break;
        }
        length += (size_t) n;
    }
    *size = length;

EXIT:
    (void) close(fd);
    return buffer;
}

struct me_lua *me_lua_new(const char *filename, bool allow_unsafe_file) {
    if (!filename) {
        (void) fprintf(stderr, "filename is NULL\n");
        return NULL;
    }

    struct me_lua *lua = calloc(1, sizeof(struct me_lua));
    if (!lua) {
        perror("calloc(1, sizeof(struct me_lua)) failed");
        return NULL;
    }
    lua->internals = LUA_NOREF;
    lua->settings.mute_self = true;

    size_t script_size = 0;
    char *script = me_lua_read_script(filename, allow_unsafe_file, &script_size);
    if (!script) {
        goto FAIL;
    }

    lua_State *L = luaL_newstate();
    if (!L) {
        (void) fprintf(stderr, "luaL_newstate() failed\n");
        free(script);
        goto FAIL;
    }
    lua->state = L;

    // registry[&me_lua_key] = lua, for the hook
    lua_pushlightuserdata(L, &me_lua_key);
    lua_pushlightuserdata(L, lua);
    lua_rawset(L, LUA_REGISTRYINDEX);

    luaL_openlibs(L);

    // the JIT stays off: count hooks only fire reliably in the interpreter
    if (luaJIT_setmode(L, 0, LUAJIT_MODE_ENGINE | LUAJIT_MODE_OFF) != 1) {
        (void) fprintf(stderr, "luaJIT_setmode(L, 0, LUAJIT_MODE_ENGINE | LUAJIT_MODE_OFF) failed\n");
        free(script);
        goto FAIL;
    }

    lua_sethook(L, me_lua_hook, LUA_MASKCOUNT, ME_HOOK_COUNT);
    me_lua_arm(lua, ME_SETUP_BUDGET_NS);

    // prelude(cdef, &message) -> internals
    if (luaL_loadbufferx(L, prelude_luac, sizeof prelude_luac, "=prelude", "b") != LUA_OK) {
        me_lua_report(L, "loading the prelude failed");
        free(script);
        goto FAIL;
    }
    lua_pushstring(L, cdef_i);
    lua_pushlightuserdata(L, &lua->message);
    if (lua_pcall(L, 2, 1, 0) != LUA_OK) {
        me_lua_report(L, "running the prelude failed");
        free(script);
        goto FAIL;
    }
    if (!lua_istable(L, -1)) {
        (void) fprintf(stderr, "the prelude returned no internals\n");
        free(script);
        goto FAIL;
    }
    lua_pushcfunction(L, me_lua_aborted);
    lua_setfield(L, -2, "aborted");
    lua->internals = luaL_ref(L, LUA_REGISTRYINDEX);

    // the script, as text only, in the sandbox the prelude installed
    lua_pushfstring(L, "@%s", filename);
    int status = luaL_loadbufferx(L, script, script_size, lua_tostring(L, -1), "t");
    lua_remove(L, -2);
    free(script);
    if (status != LUA_OK) {
        me_lua_report(L, "loading the script failed");
        goto FAIL;
    }
    if (me_lua_call(lua, 0, 0, true) != LUA_OK) {
        me_lua_report(L, "running the script failed");
        goto FAIL;
    }

    me_lua_internal(lua, "check");
    if (me_lua_call(lua, 0, 1, true) != LUA_OK) {
        me_lua_report(L, "checking the script failed");
        goto FAIL;
    }
    if (!lua_isnil(L, -1)) {
        (void) fprintf(stderr, "%s\n", lua_tostring(L, -1));
        goto FAIL;
    }
    lua_pop(L, 1);

    me_lua_internal(lua, "options");
    if (me_lua_call(lua, 0, 3, true) != LUA_OK) {
        me_lua_report(L, "reading moones options failed");
        goto FAIL;
    }
    lua->settings.fallback_deny = lua_toboolean(L, -3);
    lua->settings.mute_self = lua_toboolean(L, -2);
    lua->settings.single_client = lua_toboolean(L, -1);
    lua_pop(L, 3);

    return lua;

FAIL:
    me_lua_delete(lua);
    return NULL;
}

void me_lua_delete(struct me_lua *lua) {
    if (!lua) {
        return;
    }
    if (lua->state) {
        lua_close(lua->state);
        lua->state = NULL;
    }
    lua->message = NULL;
    free(lua);
}

void me_lua_settings(struct me_lua *lua, struct me_lua_settings *settings) {
    *settings = lua->settings;
}

static bool me_lua_read_list(lua_State *L, int index, uint32_t **list, uint32_t *count) {
    size_t n = lua_objlen(L, index);
    if (n > UINT32_MAX) {
        (void) fprintf(stderr, "too many event types\n");
        return false;
    }
    uint32_t *buffer = calloc(n ? n : 1, sizeof(uint32_t));
    if (!buffer) {
        perror("calloc failed");
        return false;
    }
    for (size_t i = 0; i < n; ++i) {
        lua_rawgeti(L, index, (int) i + 1);
        lua_Number value = lua_tonumber(L, -1);
        lua_pop(L, 1);
        if (!(value >= 0 && value <= UINT32_MAX) || (lua_Number) (uint32_t) value != value) {
            (void) fprintf(stderr, "invalid event type at %zu\n", i + 1);
            free(buffer);
            return false;
        }
        buffer[i] = (uint32_t) value;
    }
    *list = buffer;
    *count = (uint32_t) n;
    return true;
}

bool me_lua_events(struct me_lua *lua, uint32_t **auth, uint32_t *auth_count, uint32_t **notify, uint32_t *notify_count) {
    if (!lua || !auth || !auth_count || !notify || !notify_count) {
        (void) fprintf(stderr, "me_lua_events: NULL argument\n");
        return false;
    }

    lua_State *L = lua->state;
    int top = lua_gettop(L);
    bool ok = false;

    lua->message = NULL;
    me_lua_arm(lua, ME_SETUP_BUDGET_NS);

    me_lua_internal(lua, "events");
    if (me_lua_call(lua, 0, 2, false) != LUA_OK) {
        me_lua_report(L, "moones.events failed");
        goto EXIT;
    }

    uint32_t *a = NULL, *n = NULL;
    uint32_t ac = 0, nc = 0;
    if (!me_lua_read_list(L, -2, &a, &ac)) {
        goto EXIT;
    }
    if (!me_lua_read_list(L, -1, &n, &nc)) {
        free(a);
        goto EXIT;
    }
    *auth = a;
    *auth_count = ac;
    *notify = n;
    *notify_count = nc;
    ok = true;

EXIT:
    lua_settop(L, top);
    return ok;
}

bool me_lua_handler(struct me_lua *lua, const void *message, uint64_t budget_ns, struct me_lua_response *response) {
    if (!lua || !message || !response) {
        (void) fprintf(stderr, "me_lua_handler: NULL argument\n");
        return false;
    }

    if (budget_ns == 0) {
        (void) fprintf(stderr, "moones.handler skipped: the deadline has already passed\n");
        return false;
    }

    lua_State *L = lua->state;
    int top = lua_gettop(L);
    bool ok = false;

    lua->message = message;
    me_lua_arm(lua, budget_ns);

    me_lua_internal(lua, "handle");
    if (me_lua_call(lua, 0, 3, false) != LUA_OK) {
        me_lua_report(L, "moones.handler failed");
        goto EXIT;
    }

    lua_Number kind = lua_tonumber(L, -3);
    lua_Number result = lua_tonumber(L, -2);
    bool cache = lua_toboolean(L, -1);

    if (kind == ME_LUA_KIND_NOTIFY) {
        response->kind = ME_LUA_KIND_NOTIFY;
        response->result = 0;
        response->cache = false;
    } else if (kind == ME_LUA_KIND_AUTH_RESULT && (result == 0 || result == 1)) {
        response->kind = ME_LUA_KIND_AUTH_RESULT;
        response->result = (uint32_t) result;
        response->cache = cache;
    } else if (kind == ME_LUA_KIND_AUTH_FLAGS && result >= 0 && result <= UINT32_MAX && (lua_Number) (uint32_t) result == result) {
        response->kind = ME_LUA_KIND_AUTH_FLAGS;
        response->result = (uint32_t) result;
        response->cache = cache;
    } else {
        (void) fprintf(stderr, "moones.handler failed: invalid answer (kind %g, result %g)\n", kind, result);
        goto EXIT;
    }
    ok = true;

EXIT:
    lua->message = NULL;
    lua_settop(L, top);
    // a fresh budget so that bookkeeping between calls can't trip the hook
    me_lua_arm(lua, ME_NOTIFY_BUDGET_NS);
    return ok;
}
