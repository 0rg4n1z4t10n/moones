local C = ffi.C
local function exec(sid, platform, auth)
    return function ()
        local m = message(auth and "ES_EVENT_TYPE_AUTH_EXEC" or "ES_EVENT_TYPE_NOTIFY_EXEC")
        local t = process("/System/Applications/TextEdit.app/Contents/MacOS/TextEdit", sid)
        t.is_platform_binary = platform
        m.event.exec.target = t
        local event = ffi.cast("const es_event_exec_t *", ffi.cast("const uint8_t *", m) + ffi.offsetof("es_message_t", "event"))
        harness.set_exec(address(event), { "TextEdit", "file.txt" }, {})
        return address(m)
    end
end
local function open(path, fflag)
    return function ()
        local m = message("ES_EVENT_TYPE_AUTH_OPEN")
        m.event.open.file = file(path)
        m.event.open.fflag = fflag
        return address(m)
    end
end
local function fork()
    local m = message("ES_EVENT_TYPE_NOTIFY_FORK")
    m.event.fork.child = process("/bin/zsh", "com.apple.zsh", 999)
    return address(m)
end
local function exit()
    local m = message("ES_EVENT_TYPE_NOTIFY_EXIT")
    m.event.exit.stat = 3
    return address(m)
end
return {
    script = "dat/example.lua",
    events = { auth = { C.ES_EVENT_TYPE_AUTH_EXEC, C.ES_EVENT_TYPE_AUTH_OPEN }, notify = { C.ES_EVENT_TYPE_NOTIFY_EXEC, C.ES_EVENT_TYPE_NOTIFY_EXIT, C.ES_EVENT_TYPE_NOTIFY_FORK } },
    cases = {
        { name = "TextEdit denied", message = exec("com.apple.TextEdit", true, true), expect = { kind = 1, result = 1 } },
        { name = "fake TextEdit allowed", message = exec("com.apple.TextEdit", false, true), expect = { kind = 1, result = 0 } },
        { name = "write to /usr/local/bin denied", message = open("/usr/local/bin/x", 3), expect = { kind = 2, result = 1 } },
        { name = "other open allowed", message = open("/tmp/x", 3), expect = { kind = 2, result = 3 } },
        { name = "notify exec", message = exec("com.apple.TextEdit", true, false), expect = { kind = 0 } },
        { name = "notify fork", message = fork, expect = { kind = 0 } },
        { name = "notify exit", message = exit, expect = { kind = 0 } },
    },
}
