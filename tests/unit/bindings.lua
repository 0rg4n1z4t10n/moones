-- Exercises message access. Each handler returns ES_AUTH_RESULT_ALLOW (or the
-- flags) only when every assertion passed; errors fall back.

local stash

local function check_common(message)
    assert(message.version >= 1)
    assert(tostring(message.process.executable.path) == "/bin/zsh")
    assert(message.process.signing_id == message.process.signing_id)
    assert(#message.process.signing_id == 13)
    assert(message.process.signing_id.length == 13)
    assert(message.process.signing_id.data == "com.apple.zsh")
    assert(message.process.signing_id .. "!" == "com.apple.zsh!")
    assert(tostring(message.process.cdhash) == "000102030405060708090a0b0c0d0e0f10111213")
    assert(#message.process.cdhash == 20)
    assert(message.process.cdhash[19] == 19)
    assert(message.process.cdhash[20] == nil)
    assert(message.process.cdhash[-1] == nil)
    assert(audit_token_to_pid(message.process.audit_token) == 1234)
    assert(audit_token_to_euid(message.process.audit_token) == 501)
    assert(audit_token_to_pidversion(message.process.audit_token) == 7)
    assert(message.process.reserved == nil)
    assert(message.opaque == nil)
    assert(type(message.process.is_platform_binary) == "boolean")
    assert(type(message.event_type) == "number")
    assert(moones.event_name(message.event_type):find("^ES_EVENT_TYPE_"))
    -- read-only, no arithmetic
    assert(not pcall(function () message.event_type = 1 end))
    assert(not pcall(function () return message.process + 1 end))
    assert(not pcall(function () return message[0] end) or message[0] == nil)
end

function moones.handler(message)
    if stash then
        -- a message kept from an earlier call is dead
        local ok, err = pcall(function () return stash.version end)
        assert(not ok and tostring(err):find("after its handler returned"), "stale message still readable")
    end
    stash = message

    check_common(message)
    local et = message.event_type

    if et == ES_EVENT_TYPE_AUTH_EXEC then
        local exec = message.event.exec
        assert(message.event.open == nil, "wrong union member visible")
        assert(tostring(exec.target.signing_id) == "com.apple.TextEdit")
        if message.version >= 7 then
            assert(tostring(exec.dyld_exec_path) == "/usr/lib/dyld")
            assert(tostring(exec.cwd.path) == "/tmp")
            assert(message.seq_num == 42)
            assert(message.thread.thread_id == 99)
        else
            assert(exec.dyld_exec_path == nil, "dyld_exec_path visible before version 7")
            assert(exec.cwd == nil, "cwd visible before version 3")
            assert(exec.script == nil)
            assert(message.seq_num == nil, "seq_num visible before version 2")
            assert(message.thread == nil, "thread visible before version 4")
        end
        assert(exec.script == nil, "NULL pointer is not nil")
        assert(es_exec_arg_count(exec) == 2)
        assert(tostring(es_exec_arg(exec, 0)) == "open")
        assert(tostring(es_exec_arg(exec, 1)) == "-a")
        assert(not pcall(es_exec_arg, exec, 2))
        assert(not pcall(es_exec_arg, exec, -1))
        assert(es_exec_env_count(exec) == 1)
        assert(tostring(es_exec_env(exec, 0)) == "HOME=/var/root")
        assert(not pcall(es_exec_arg, message.process, 0), "wrong type accepted")
        return ES_AUTH_RESULT_ALLOW, true
    end

    if et == ES_EVENT_TYPE_AUTH_OPEN then
        assert(tostring(message.event.open.file.path) == "/usr/local/bin/tool")
        assert(message.event.open.fflag == FREAD + FWRITE)
        assert(message.action.auth ~= nil)
        assert(message.action.notify == nil)
        return bit.band(0xFFFFFFFF, bit.bnot(FWRITE)) % 0x100000000
    end

    if et == ES_EVENT_TYPE_NOTIFY_RENAME then
        local rename = message.event.rename
        assert(tostring(rename.source.path) == "/a")
        assert(rename.destination.existing_file == nil)
        assert(tostring(rename.destination.new_path.dir.path) == "/b")
        assert(tostring(rename.destination.new_path.filename) == "c")
        assert(message.action.auth == nil)
        return
    end

    if et == ES_EVENT_TYPE_NOTIFY_SU then
        local su = message.event.su
        assert(#su.argv == 2)
        assert(tostring(su.argv[0]) == "su")
        assert(tostring(su.argv[1]) == "root")
        assert(su.argv[2] == nil)
        assert(su.env == nil)
        assert(su.to_uid == nil, "to_uid visible with has_to_uid false")
        return
    end

    if et == ES_EVENT_TYPE_NOTIFY_AUTHENTICATION then
        local a = message.event.authentication
        assert(a.data.touchid == nil)
        assert(a.data.od ~= nil)
        assert(tostring(a.data.od.record_name) == "pedro")
        return
    end

    error("unexpected event " .. tostring(moones.event_name(et)))
end

function moones.events()
    return {
        ES_EVENT_TYPE_AUTH_EXEC,
        ES_EVENT_TYPE_AUTH_OPEN,
        ES_EVENT_TYPE_NOTIFY_RENAME,
        ES_EVENT_TYPE_NOTIFY_SU,
        ES_EVENT_TYPE_NOTIFY_AUTHENTICATION,
        ES_EVENT_TYPE_AUTH_EXEC,
    }
end
