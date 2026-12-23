-- moones.events returns several invalid lists, picked by the time it's called
local lists = {
    { -1 },
    { ES_EVENT_TYPE_LAST },
    { ES_EVENT_TYPE_RESERVED_0 },
    {},
    "not a table",
    { 1.5 },
    { [1] = ES_EVENT_TYPE_NOTIFY_EXEC, [3] = ES_EVENT_TYPE_NOTIFY_EXIT },
    { ES_EVENT_TYPE_NOTIFY_EXIT, ES_EVENT_TYPE_NOTIFY_EXIT, ES_EVENT_TYPE_AUTH_EXEC },
}
local call = 0
function moones.events()
    call = call + 1
    return lists[call]
end
function moones.handler() end
