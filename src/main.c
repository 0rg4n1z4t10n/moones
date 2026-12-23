//
// Created by Pedro Tôrres on 2024-11-17.
//

#include <dispatch/dispatch.h>
#include <mach/mach.h>
#include <mach/mach_time.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <EndpointSecurity/EndpointSecurity.h>

#include "lua.h"

// Share of an AUTH message's time window kept back for answering, and its bounds.
#define ME_MARGIN_DIVISOR 5
#define ME_MARGIN_MIN_NS (1000ull * 1000 * 1000)

// Time allowed for a NOTIFY handler call.
#define ME_NOTIFY_BUDGET_NS (5ull * 1000 * 1000 * 1000)

struct me_context {
    struct me_lua *lua;
    bool fallback_deny;
    dispatch_queue_t watchdog;
};

// Shared between a handler call and its watchdog: whoever answers first wins.
struct me_pending {
    atomic_bool responded;
    atomic_int references;
    es_client_t *client;
    const es_message_t *message;
    bool flags;
    bool fallback_deny;
};

static mach_timebase_info_data_t me_timebase;

static uint64_t me_ticks_to_ns(uint64_t ticks) {
    return ticks / me_timebase.denom * me_timebase.numer + ticks % me_timebase.denom * me_timebase.numer / me_timebase.denom;
}

static void me_retain_message(const es_message_t *message, const es_message_t **retained) {
#if __MAC_OS_X_VERSION_MIN_REQUIRED >= 110000
    es_retain_message(message);
    *retained = message;
#else
    if (__builtin_available(macOS 11.0, *)) {
        es_retain_message(message);
        *retained = message;
    } else {
        *retained = es_copy_message(message);
    }
#endif
}

static void me_release_message(const es_message_t *message) {
#if __MAC_OS_X_VERSION_MIN_REQUIRED >= 110000
    es_release_message(message);
#else
    if (__builtin_available(macOS 11.0, *)) {
        es_release_message(message);
    } else {
        es_free_message((es_message_t *) message);
    }
#endif
}

static void me_pending_release(struct me_pending *pending) {
    if (atomic_fetch_sub(&pending->references, 1) == 1) {
        me_release_message(pending->message);
        free(pending);
    }
}

static struct me_lua_response me_fallback(bool flags, bool deny) {
    struct me_lua_response response;
    response.kind = flags ? ME_LUA_KIND_AUTH_FLAGS : ME_LUA_KIND_AUTH_RESULT;
    if (flags) {
        response.result = deny ? 0 : UINT32_MAX;
    } else {
        response.result = deny ? ES_AUTH_RESULT_DENY : ES_AUTH_RESULT_ALLOW;
    }
    response.cache = false;
    return response;
}

static es_respond_result_t me_respond_once(es_client_t *client, const es_message_t *message, struct me_lua_response response) {
    if (response.kind == ME_LUA_KIND_AUTH_FLAGS) {
        return es_respond_flags_result(client, message, response.result, response.cache);
    }
    return es_respond_auth_result(client, message, (es_auth_result_t) response.result, response.cache);
}

// Answers an AUTH message; if the answer is refused, answers with the fallback.
static void me_respond(es_client_t *client, const es_message_t *message, struct me_lua_response response, bool flags, bool fallback_deny) {
    es_respond_result_t result = me_respond_once(client, message, response);
    if (result == ES_RESPOND_RESULT_SUCCESS) {
        return;
    }
    (void) fprintf(stderr, "es_respond_*_result(client, message, %u, %d) failed: %d\n", response.result, response.cache, result);
    struct me_lua_response fallback = me_fallback(flags, fallback_deny);
    if (fallback.result != response.result || response.cache) {
        result = me_respond_once(client, message, fallback);
        if (result != ES_RESPOND_RESULT_SUCCESS) {
            (void) fprintf(stderr, "es_respond_*_result(client, message, %u, false) failed: %d\n", fallback.result, result);
        }
    }
}

static void me_handle(struct me_context *context, es_client_t *client, const es_message_t *message) {
    bool is_auth = message->action_type == ES_ACTION_TYPE_AUTH;
    bool is_flags = is_auth && message->event_type == ES_EVENT_TYPE_AUTH_OPEN;

    uint64_t budget_ns = ME_NOTIFY_BUDGET_NS;
    struct me_pending *pending = NULL;

    if (is_auth) {
        uint64_t now = mach_absolute_time();
        uint64_t window_ns = message->deadline > now ? me_ticks_to_ns(message->deadline - now) : 0;
        uint64_t margin_ns = window_ns / ME_MARGIN_DIVISOR;
        if (margin_ns < ME_MARGIN_MIN_NS) {
            margin_ns = ME_MARGIN_MIN_NS;
        }
        if (margin_ns > window_ns / 2) {
            margin_ns = window_ns / 2;
        }
        budget_ns = window_ns - margin_ns;

        // If Lua is stuck somewhere the hook can't reach (a blocked write to
        // stdout, say), the watchdog answers with the fallback halfway through
        // the margin.
        pending = calloc(1, sizeof(struct me_pending));
        if (pending) {
            atomic_init(&pending->responded, false);
            atomic_init(&pending->references, 2);
            pending->client = client;
            pending->flags = is_flags;
            pending->fallback_deny = context->fallback_deny;
            me_retain_message(message, &pending->message);
            if (!pending->message) {
                free(pending);
                pending = NULL;
            }
        }
        if (pending) {
            uint64_t fire_ns = budget_ns + margin_ns / 2;
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t) fire_ns), context->watchdog, ^{
                if (!atomic_exchange(&pending->responded, true)) {
                    (void) fprintf(stderr, "moones.handler is still running close to the deadline; answering with the fallback\n");
                    me_respond(pending->client, pending->message, me_fallback(pending->flags, pending->fallback_deny), pending->flags, pending->fallback_deny);
                }
                me_pending_release(pending);
            });
        }
    }

    struct me_lua_response response;
    bool ok = me_lua_handler(context->lua, message, budget_ns, &response);

    if (is_auth) {
        if (!ok) {
            response = me_fallback(is_flags, context->fallback_deny);
        }
        if (!pending || !atomic_exchange(&pending->responded, true)) {
            me_respond(client, message, response, is_flags, context->fallback_deny);
        }
        if (pending) {
            me_pending_release(pending);
        }
    }
}

static bool me_mute_self(es_client_t *client) {
    audit_token_t token;
    mach_msg_type_number_t count = TASK_AUDIT_TOKEN_COUNT;
    kern_return_t kr = task_info(mach_task_self(), TASK_AUDIT_TOKEN, (task_info_t) &token, &count);
    if (kr != KERN_SUCCESS) {
        (void) fprintf(stderr, "task_info(mach_task_self(), TASK_AUDIT_TOKEN, ...) failed: %d\n", kr);
        return false;
    }
    es_return_t ret = es_mute_process(client, &token);
    if (ret != ES_RETURN_SUCCESS) {
        (void) fprintf(stderr, "es_mute_process(client, &token) failed: %d\n", ret);
        return false;
    }
    return true;
}

static es_client_t *me_client(struct me_lua *lua, struct me_lua_settings settings, const uint32_t *events, uint32_t event_count, const char *label) {
    struct me_context *context = calloc(1, sizeof(struct me_context));
    if (!context) {
        perror("calloc failed");
        return NULL;
    }
    context->lua = lua;
    context->fallback_deny = settings.fallback_deny;
    context->watchdog = dispatch_queue_create("moones.watchdog", DISPATCH_QUEUE_SERIAL);

    es_client_t *client = NULL;
    es_new_client_result_t new_client_result = es_new_client(&client, ^(es_client_t *c, const es_message_t *message) {
        me_handle(context, c, message);
    });
    if (new_client_result != ES_NEW_CLIENT_RESULT_SUCCESS) {
        (void) fprintf(stderr, "es_new_client(&client, ^(es_client_t *client, const es_message_t *message) { ... }) failed: %d\n", new_client_result);
        return NULL;
    }

    if (settings.mute_self && !me_mute_self(client)) {
        (void) es_delete_client(client);
        return NULL;
    }

    es_return_t ret = es_subscribe(client, (const es_event_type_t *) events, event_count);
    if (ret != ES_RETURN_SUCCESS) {
        (void) fprintf(stderr, "es_subscribe(client, events, event_count) failed for the %s client: %d\n", label, ret);
        (void) es_delete_client(client);
        return NULL;
    }
    return client;
}

static void me_usage(const char *argv0) {
    (void) fprintf(stderr, "usage: %s [--allow-unsafe-script] SCRIPT\n", argv0);
}

static es_client_t *me_clients[2];

static void me_shutdown(int signal_number) {
    for (size_t i = 0; i < sizeof me_clients / sizeof *me_clients; ++i) {
        if (me_clients[i]) {
            (void) es_unsubscribe_all(me_clients[i]);
            (void) es_delete_client(me_clients[i]);
            me_clients[i] = NULL;
        }
    }
    (void) fflush(stdout);
    (void) fflush(stderr);
    exit(signal_number == SIGTERM || signal_number == SIGINT ? EXIT_SUCCESS : EXIT_FAILURE);
}

int main(int argc, const char *argv[]) {
    bool allow_unsafe_script = false;
    const char *filename = NULL;
    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--allow-unsafe-script") == 0) {
            allow_unsafe_script = true;
        } else if (!filename && argv[i][0] != '-') {
            filename = argv[i];
        } else {
            me_usage(argv[0]);
            return EXIT_FAILURE;
        }
    }
    if (!filename) {
        me_usage(argv[0]);
        return EXIT_FAILURE;
    }

    (void) setvbuf(stdout, NULL, _IOLBF, 0);
    (void) mach_timebase_info(&me_timebase);

    struct me_lua *lua = me_lua_new(filename, allow_unsafe_script);
    if (!lua) {
        return EXIT_FAILURE;
    }

    struct me_lua_settings settings;
    me_lua_settings(lua, &settings);

    uint32_t *auth = NULL, *notify = NULL, auth_count = 0, notify_count = 0;
    if (!me_lua_events(lua, &auth, &auth_count, &notify, &notify_count)) {
        me_lua_delete(lua);
        return EXIT_FAILURE;
    }

    if (settings.single_client || auth_count == 0 || notify_count == 0) {
        // one client, one Lua state
        uint32_t count = auth_count + notify_count;
        uint32_t *all = calloc(count, sizeof(uint32_t));
        if (!all) {
            perror("calloc failed");
            return EXIT_FAILURE;
        }
        memcpy(all, auth, auth_count * sizeof(uint32_t));
        memcpy(all + auth_count, notify, notify_count * sizeof(uint32_t));
        me_clients[0] = me_client(lua, settings, all, count, "single");
        free(all);
        if (!me_clients[0]) {
            return EXIT_FAILURE;
        }
    } else {
        // AUTH and NOTIFY on separate clients, each with its own Lua state, so
        // a burst of NOTIFY events can't hold up AUTH answers
        struct me_lua *notify_lua = me_lua_new(filename, allow_unsafe_script);
        if (!notify_lua) {
            return EXIT_FAILURE;
        }
        me_clients[0] = me_client(lua, settings, auth, auth_count, "AUTH");
        if (!me_clients[0]) {
            return EXIT_FAILURE;
        }
        me_clients[1] = me_client(notify_lua, settings, notify, notify_count, "NOTIFY");
        if (!me_clients[1]) {
            me_shutdown(SIGABRT);
        }
    }
    free(auth);
    free(notify);

    int signals[] = { SIGINT, SIGTERM, SIGHUP };
    for (size_t i = 0; i < sizeof signals / sizeof *signals; ++i) {
        (void) signal(signals[i], SIG_IGN);
        dispatch_source_t source = dispatch_source_create(DISPATCH_SOURCE_TYPE_SIGNAL, (uintptr_t) signals[i], 0, dispatch_get_main_queue());
        int number = signals[i];
        dispatch_source_set_event_handler(source, ^{
            me_shutdown(number);
        });
        dispatch_resume(source);
    }

    dispatch_main();
}
