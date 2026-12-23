local function m(signing_id)
    return function ()
        return address(message("ES_EVENT_TYPE_AUTH_EXEC", { process = process("/bin/test", signing_id) }))
    end
end

return {
    cases = {
        { name = "infinite loop stops at the budget", message = m("loop"), budget_ms = 200, max_ms = 1000, expect = { ok = false } },
        { name = "still answers after an abort", message = m("fine"), budget_ms = 200, expect = { kind = 1, result = 0 } },
        { name = "pcall can't swallow the abort", message = m("swallow"), budget_ms = 200, max_ms = 1000, expect = { ok = false } },
        { name = "xpcall can't swallow the abort", message = m("xswallow"), budget_ms = 200, max_ms = 1000, expect = { ok = false } },
        { name = "coroutine.resume can't swallow the abort", message = m("coroutine"), budget_ms = 200, max_ms = 1000, expect = { ok = false } },
        { name = "huge string.rep is refused", message = m("rep"), budget_ms = 2000, expect = { ok = false } },
        { name = "memory limit", message = m("memory"), budget_ms = 60000, expect = { ok = false } },
        { name = "zero budget", message = m("fine"), budget_ms = 0, expect = { ok = false } },
        { name = "fine afterwards", message = m("fine"), budget_ms = 2000, expect = { kind = 1, result = 0 } },
    },
}
