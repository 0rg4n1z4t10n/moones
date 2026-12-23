local C = ffi.C
-- each `events` check calls moones.events once; the harness runs one check,
-- so this file drives the rest through extra_events
return {
    events_sequence = {
        { ok = false }, { ok = false }, { ok = false }, { ok = false },
        { ok = false }, { ok = false }, { ok = false },
        { ok = true, auth = { C.ES_EVENT_TYPE_AUTH_EXEC }, notify = { C.ES_EVENT_TYPE_NOTIFY_EXIT } },
    },
}
