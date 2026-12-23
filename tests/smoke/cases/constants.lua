-- expect-status: 1
-- expect-stderr: @es-client
-- Endpoint Security constants resolve as globals with their SDK values.
assert(ES_EVENT_TYPE_AUTH_EXEC == 0, "ES_EVENT_TYPE_AUTH_EXEC")
assert(ES_EVENT_TYPE_AUTH_OPEN == 1, "ES_EVENT_TYPE_AUTH_OPEN")
assert(ES_EVENT_TYPE_NOTIFY_EXEC == 9, "ES_EVENT_TYPE_NOTIFY_EXEC")
assert(ES_EVENT_TYPE_NOTIFY_FORK == 11, "ES_EVENT_TYPE_NOTIFY_FORK")
assert(ES_AUTH_RESULT_ALLOW == 0, "ES_AUTH_RESULT_ALLOW")
assert(ES_AUTH_RESULT_DENY == 1, "ES_AUTH_RESULT_DENY")
assert(ES_ACTION_TYPE_AUTH == 0, "ES_ACTION_TYPE_AUTH")
assert(ES_ACTION_TYPE_NOTIFY == 1, "ES_ACTION_TYPE_NOTIFY")
assert(NOT_A_CONSTANT == nil, "unknown names are nil")

function moones.events ()
    return {
        ES_EVENT_TYPE_NOTIFY_EXEC,
    }
end

function moones.handler (message)
    return 0
end
