-- Answers are validated per event kind.
function moones.handler(message)
    local name = tostring(message.process.signing_id)
    if name == "allow" then return ES_AUTH_RESULT_ALLOW end
    if name == "deny" then return ES_AUTH_RESULT_DENY, false end
    if name == "true" then return true end
    if name == "false" then return false end
    if name == "flags-all" then return 0xFFFFFFFF end
    if name == "out-of-range" then return 2 end
    if name == "fraction" then return 0.5 end
    if name == "nil" then return nil end
    if name == "bad-cache" then return ES_AUTH_RESULT_ALLOW, "yes" end
    if name == "cache" then return ES_AUTH_RESULT_DENY, true end
    if name == "error" then error("policy bug") end
    if name == "negative" then return -1 end
    if name == "too-big" then return 0x100000000 end
    return 0
end

function moones.events()
    return { ES_EVENT_TYPE_AUTH_EXEC, ES_EVENT_TYPE_AUTH_OPEN, ES_EVENT_TYPE_NOTIFY_EXIT }
end

moones.fallback = "deny"
