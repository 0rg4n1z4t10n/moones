--
-- Builders for synthetic Endpoint Security messages, shared by *.cases.lua.
-- Runs in the harness's own LuaJIT state, not in the MoonES sandbox.
--

local keep = {}

local function anchor(x)
    keep[#keep + 1] = x
    return x
end

function address(cd)
    if not tostring(ffi.typeof(cd)):find("%*") then cd = ffi.cast("const void *", cd) end
    return tonumber(ffi.cast("uintptr_t", cd))
end

function token(s)
    local t = anchor(ffi.new("es_string_token_t"))
    anchor(s)
    t.length = #s
    t.data = s
    return t
end

function file(path)
    local f = anchor(ffi.new("es_file_t"))
    f.path = token(path)
    return f
end

function process(path, signing_id, pid)
    local p = anchor(ffi.new("es_process_t"))
    p.executable = file(path)
    p.signing_id = token(signing_id or "")
    p.team_id = token("")
    p.audit_token.val[1] = 501   -- euid
    p.audit_token.val[5] = pid or 1234
    p.audit_token.val[7] = 7     -- pidversion
    p.ppid = 1
    for i = 0, 19 do p.cdhash[i] = i end
    return p
end

-- message("ES_EVENT_TYPE_AUTH_EXEC", { version = 8 }) -> es_message_t cdata
function message(event_type, options)
    options = options or {}
    local m = anchor(ffi.new("es_message_t"))
    m.version = options.version or 8
    m.event_type = ffi.C[event_type]
    local auth = event_type:find("^ES_EVENT_TYPE_AUTH_") ~= nil
    m.action_type = auth and ffi.C.ES_ACTION_TYPE_AUTH or ffi.C.ES_ACTION_TYPE_NOTIFY
    m.process = options.process or process("/bin/zsh", "com.apple.zsh")
    m.seq_num = 42
    m.global_seq_num = 4242
    if options.thread then
        local t = anchor(ffi.new("es_thread_t"))
        t.thread_id = options.thread
        m.thread = t
    end
    return m
end

function new(ctype)
    return anchor(ffi.new(ctype))
end
