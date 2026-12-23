-- Handlers that never finish on their own.
function moones.handler(message)
    local name = tostring(message.process.signing_id)
    if name == "loop" then
        while true do end
    elseif name == "swallow" then
        while true do pcall(function () while true do end end) end
    elseif name == "xswallow" then
        while true do xpcall(function () while true do end end, function (e) return e end) end
    elseif name == "coroutine" then
        while true do
            local co = coroutine.create(function () while true do end end)
            coroutine.resume(co)
        end
    elseif name == "memory" then
        local t = {}
        while true do t[#t + 1] = string.rep("x", 1024) .. #t end
    elseif name == "rep" then
        return #string.rep("x", 1024 * 1024 * 1024) == 0
    end
    return ES_AUTH_RESULT_ALLOW
end

function moones.events()
    return { ES_EVENT_TYPE_AUTH_EXEC }
end
