local C = ffi.C

local function exec(version)
    return function ()
        local m = message("ES_EVENT_TYPE_AUTH_EXEC", { version = version, thread = 99 })
        m.event.exec.target = process("/System/Applications/TextEdit.app/Contents/MacOS/TextEdit", "com.apple.TextEdit")
        m.event.exec.cwd = file("/tmp")
        m.event.exec.dyld_exec_path = token("/usr/lib/dyld")
        local event = ffi.cast("const es_event_exec_t *", ffi.cast("const uint8_t *", m) + ffi.offsetof("es_message_t", "event"))
        harness.set_exec(address(event), { "open", "-a" }, { "HOME=/var/root" })
        return address(m)
    end
end

local function open()
    local m = message("ES_EVENT_TYPE_AUTH_OPEN")
    m.event.open.file = file("/usr/local/bin/tool")
    m.event.open.fflag = 3
    return address(m)
end

local function rename()
    local m = message("ES_EVENT_TYPE_NOTIFY_RENAME")
    m.event.rename.source = file("/a")
    m.event.rename.destination_type = C.ES_DESTINATION_TYPE_NEW_PATH
    m.event.rename.destination.new_path.dir = file("/b")
    m.event.rename.destination.new_path.filename = token("c")
    return address(m)
end

local function su()
    local m = message("ES_EVENT_TYPE_NOTIFY_SU")
    local s = new("es_event_su_t")
    local argv = new("es_string_token_t[2]")
    argv[0] = token("su")
    argv[1] = token("root")
    s.argc = 2
    s.argv = argv
    s.has_to_uid = false
    m.event.su = s
    return address(m)
end

local function authentication()
    local m = message("ES_EVENT_TYPE_NOTIFY_AUTHENTICATION")
    local a = new("es_event_authentication_t")
    local od = new("es_event_authentication_od_t")
    od.record_name = token("pedro")
    a.success = true
    a.type = C.ES_AUTHENTICATION_TYPE_OD
    a.data.od = od
    m.event.authentication = a
    return address(m)
end

return {
    settings = { fallback_deny = false, mute_self = true, single_client = false },
    events = {
        auth = { C.ES_EVENT_TYPE_AUTH_EXEC, C.ES_EVENT_TYPE_AUTH_OPEN },
        notify = { C.ES_EVENT_TYPE_NOTIFY_RENAME, C.ES_EVENT_TYPE_NOTIFY_SU, C.ES_EVENT_TYPE_NOTIFY_AUTHENTICATION },
    },
    cases = {
        { name = "exec, message version 8", message = exec(8), expect = { kind = 1, result = C.ES_AUTH_RESULT_ALLOW, cache = true } },
        { name = "exec, message version 1", message = exec(1), expect = { kind = 1, result = C.ES_AUTH_RESULT_ALLOW, cache = true } },
        { name = "open flags", message = open, expect = { kind = 2, result = 0xFFFFFFFD } },
        { name = "rename to a new path", message = rename, expect = { kind = 0 } },
        { name = "su argv", message = su, expect = { kind = 0 } },
        { name = "authentication union", message = authentication, expect = { kind = 0 } },
    },
}
