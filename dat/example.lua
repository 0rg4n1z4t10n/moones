-- Based on Apple's "Monitoring System Events with Endpoint Security" sample.
--
-- Run it as root with: sudo MoonES example.lua
-- (the script must be owned by root and not writable by others; see README)

local function pid(process)
    return audit_token_to_pid(process.audit_token)
end

local function onauthexec (message)
    local target = message.event.exec.target

    -- a signing identifier alone can be claimed by any ad hoc signed binary,
    -- so only trust it for Apple platform binaries
    if target.is_platform_binary and tostring(target.signing_id) == "com.apple.TextEdit" then
        return ES_AUTH_RESULT_DENY
    end

    return ES_AUTH_RESULT_ALLOW
end

local function onauthopen (message)
    local open = message.event.open
    local path = tostring(open.file.path)

    if string.sub(path, 1, 15) == "/usr/local/bin/" then
        -- allow everything that was asked for except writing
        return bit.band(open.fflag, bit.bnot(FWRITE)) % 0x100000000
    end

    return open.fflag -- allow everything that was asked for
end

local function onnotifyexec (message)
    local exec = message.event.exec
    local args = {}
    for i = 0, es_exec_arg_count(exec) - 1 do
        args[#args + 1] = tostring(es_exec_arg(exec, i))
    end

    print(string.format("%s (pid: %d) | EXEC: New image: %s %s",
        tostring(message.process.executable.path), pid(message.process),
        tostring(exec.target.executable.path), table.concat(args, " ")))
end

local function onnotifyexit (message)
    print(string.format("%s (pid: %d) | EXIT: status: %d",
        tostring(message.process.executable.path), pid(message.process),
        message.event.exit.stat))
end

local function onnotifyfork (message)
    print(string.format("%s (pid: %d) | FORK: Child pid: %d",
        tostring(message.process.executable.path), pid(message.process),
        pid(message.event.fork.child)))
end

function moones.handler (message)
    local et = message.event_type

    if et == ES_EVENT_TYPE_AUTH_EXEC then
        return onauthexec(message)
    end

    if et == ES_EVENT_TYPE_AUTH_OPEN then
        return onauthopen(message)
    end

    if et == ES_EVENT_TYPE_NOTIFY_EXEC then
        return onnotifyexec(message)
    end

    if et == ES_EVENT_TYPE_NOTIFY_EXIT then
        return onnotifyexit(message)
    end

    if et == ES_EVENT_TYPE_NOTIFY_FORK then
        return onnotifyfork(message)
    end

    error("unexpected event type " .. tostring(moones.event_name(et)), 2)
end

function moones.events ()
    return {
        ES_EVENT_TYPE_AUTH_EXEC,
        ES_EVENT_TYPE_AUTH_OPEN,
        ES_EVENT_TYPE_NOTIFY_EXEC,
        ES_EVENT_TYPE_NOTIFY_EXIT,
        ES_EVENT_TYPE_NOTIFY_FORK,
    }
end
