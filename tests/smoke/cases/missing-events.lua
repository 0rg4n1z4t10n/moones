-- expect-status: 1
-- expect-stderr: ^moones\.events is not a function$
function moones.handler (message)
    return 0
end
