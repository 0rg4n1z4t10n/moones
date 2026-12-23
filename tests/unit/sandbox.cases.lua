return {
    settings = { fallback_deny = false, mute_self = false, single_client = true },
    events = { auth = {}, notify = { ffi.C.ES_EVENT_TYPE_NOTIFY_EXEC } },
}
