local C = ffi.C

local function m(event_type, signing_id)
    return function ()
        return address(message(event_type, { process = process("/bin/test", signing_id) }))
    end
end

local EXEC, OPEN, EXIT = "ES_EVENT_TYPE_AUTH_EXEC", "ES_EVENT_TYPE_AUTH_OPEN", "ES_EVENT_TYPE_NOTIFY_EXIT"
local ALLOW, DENY = C.ES_AUTH_RESULT_ALLOW, C.ES_AUTH_RESULT_DENY

return {
    settings = { fallback_deny = true },
    events = { auth = { C.ES_EVENT_TYPE_AUTH_EXEC, C.ES_EVENT_TYPE_AUTH_OPEN }, notify = { C.ES_EVENT_TYPE_NOTIFY_EXIT } },
    cases = {
        { name = "allow", message = m(EXEC, "allow"), expect = { kind = 1, result = ALLOW } },
        { name = "deny", message = m(EXEC, "deny"), expect = { kind = 1, result = DENY } },
        { name = "true allows", message = m(EXEC, "true"), expect = { kind = 1, result = ALLOW } },
        { name = "false denies", message = m(EXEC, "false"), expect = { kind = 1, result = DENY } },
        { name = "cache", message = m(EXEC, "cache"), expect = { kind = 1, result = DENY, cache = true } },
        { name = "flags value for exec is refused", message = m(EXEC, "flags-all"), expect = { ok = false } },
        { name = "2 for exec is refused", message = m(EXEC, "out-of-range"), expect = { ok = false } },
        { name = "fraction is refused", message = m(EXEC, "fraction"), expect = { ok = false } },
        { name = "nil for exec is refused", message = m(EXEC, "nil"), expect = { ok = false } },
        { name = "non-boolean cache is refused", message = m(EXEC, "bad-cache"), expect = { ok = false } },
        { name = "script error", message = m(EXEC, "error"), expect = { ok = false } },
        { name = "open flags", message = m(OPEN, "flags-all"), expect = { kind = 2, result = 0xFFFFFFFF } },
        { name = "open true", message = m(OPEN, "true"), expect = { kind = 2, result = 0xFFFFFFFF } },
        { name = "open false", message = m(OPEN, "false"), expect = { kind = 2, result = 0 } },
        { name = "open negative is refused", message = m(OPEN, "negative"), expect = { ok = false } },
        { name = "open above 32 bits is refused", message = m(OPEN, "too-big"), expect = { ok = false } },
        { name = "open nil is refused", message = m(OPEN, "nil"), expect = { ok = false } },
        { name = "notify ignores the value", message = m(EXIT, "flags-all"), expect = { kind = 0 } },
        { name = "notify nil", message = m(EXIT, "nil"), expect = { kind = 0 } },
        { name = "notify error is reported", message = m(EXIT, "error"), expect = { ok = false } },
    },
}
