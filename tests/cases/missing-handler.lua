-- expect-status: 1
-- expect-stderr: ^moones\.handler is not a function$
function moones.events ()
    return {}
end
