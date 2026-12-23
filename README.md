# 🌙 MoonES
Lua-Scriptable Endpoint Security for macOS

## Pronunciation
[/mˈuːnz/](dat/pronunciation.mp3), like the plural of Moon.

## Getting Started
1. Download the PKG from the [latest release](../../releases/latest), sign it as described in [docs/signing.md](docs/signing.md), and install it.
2. Write a Lua script for MoonES, and make it owned by root and writable only by root: `sudo chown root:wheel script.lua && sudo chmod 644 script.lua`.
3. Give Full Disk Access to Terminal (or, more narrowly, to whatever starts MoonES).
4. Run `sudo /Applications/MoonES.app/Contents/MacOS/MoonES ./script.lua` in Terminal. Press Control-C to stop it.

Scripts run as root and decide what every process on the Mac may do, so MoonES refuses a script that isn't a regular file owned by root, that group or others can write, or that sits in a directory others can write (sticky directories such as `/tmp` excepted). `--allow-unsafe-script` turns that check off for development.

## Scripting
The script must define two functions, `moones.events` and `moones.handler`. [dat/example.lua](dat/example.lua) is a complete example based on Apple's [Monitoring System Events with Endpoint Security](https://developer.apple.com/documentation/endpointsecurity/monitoring-system-events-with-endpoint-security?language=objc) sample code.

### `moones.events`
Returns an array of the events to subscribe to. The constants of [es_event_type_t](https://developer.apple.com/documentation/endpointsecurity/es_event_type_t?language=objc) are available as globals, named as in Objective-C. Every event type of the macOS SDK MoonES was built with is available; an event the running macOS doesn't support makes the subscription fail. MoonES refuses an empty list, values that aren't integers, and values outside the defined event types (including the `ES_EVENT_TYPE_RESERVED_*` ones); duplicates are ignored.

```lua
function moones.events ()
    return {
        ES_EVENT_TYPE_AUTH_EXEC,
        ES_EVENT_TYPE_NOTIFY_OPEN,
    }
end
```

### `moones.handler`
Receives each message as an [es_message_t](https://developer.apple.com/documentation/endpointsecurity/es_message_t?language=objc) whose members are named as in Objective-C, for example `message.event.exec.target.executable.path`.

What it returns depends on the event:

| Event | Return |
| --- | --- |
| `ES_EVENT_TYPE_AUTH_OPEN` | the authorized flags for [es_respond_flags_result](https://developer.apple.com/documentation/endpointsecurity/es_respond_flags_result(_:_:_:_:)?language=objc), an integer from `0` to `0xFFFFFFFF` (`message.event.open.fflag` allows everything asked for), or `true`/`false` for all or nothing |
| other `ES_EVENT_TYPE_AUTH_*` | `ES_AUTH_RESULT_ALLOW` or `ES_AUTH_RESULT_DENY` for [es_respond_auth_result](https://developer.apple.com/documentation/endpointsecurity/es_respond_auth_result(_:_:_:_:)?language=objc), or `true`/`false` |
| `ES_EVENT_TYPE_NOTIFY_*` | anything; it's ignored |

For AUTH events a second return value `true` lets Endpoint Security cache the answer.

```lua
function moones.handler (message)
    if message.event_type == ES_EVENT_TYPE_AUTH_EXEC then
        local target = message.event.exec.target
        if target.is_platform_binary and tostring(target.signing_id) == "com.apple.TextEdit" then
            return ES_AUTH_RESULT_DENY
        end
        return ES_AUTH_RESULT_ALLOW, true
    end

    print(tostring(message.event.open.file.path))
end
```

### Messages
The message and everything reached from it are read-only objects that check every access:

- Fields that the message's version doesn't have yet (the SDK marks them "available only if message version >= N", for example `message.seq_num` before version 2 or `message.event.exec.cwd` before version 3) read as `nil`.
- Union members that don't apply read as `nil`: `message.event.exec` on an open event, `rename.destination.new_path` when the destination is an existing file, `authentication.data.touchid` on an Open Directory authentication, `su.to_uid` when `has_to_uid` is false, and so on.
- NULL pointers read as `nil`, so `if message.event.exec.script then` works.
- `es_string_token_t` values convert with `tostring`, have `.length`, `.data` (a Lua string) and `#`, and concatenate with `..`.
- Fixed arrays such as `cdhash` and `audit_token.val` index from 0, check bounds, and have `#`; byte arrays `tostring` to hex and `char` arrays to text. Counted arrays such as `su.argv` (`argc` long) work the same way.
- 64-bit integers (`seq_num`, `mach_time`, `deadline`, `thread_id`) stay 64-bit LuaJIT numbers, so they print with a `ULL` suffix; use `tonumber` for plain numbers.
- Writing a field, pointer arithmetic and reserved or opaque members aren't available.
- A message is only valid during the handler call that received it; using it later raises an error.

### Helpers
- `audit_token_to_pid`, `audit_token_to_pidversion`, `audit_token_to_euid`, `audit_token_to_ruid`, `audit_token_to_egid`, `audit_token_to_rgid`, `audit_token_to_auid` and `audit_token_to_asid` take an `audit_token_t`, as in libbsm: `audit_token_to_pid(message.process.audit_token)`.
- `es_exec_arg_count`, `es_exec_arg`, `es_exec_env_count`, `es_exec_env`, `es_exec_fd_count` and `es_exec_fd` take `message.event.exec`, as in libEndpointSecurity, with indexes from 0 and checked.
- `moones.event_name(message.event_type)` gives the constant's name, for logging.
- `FREAD`, `FWRITE`, `FAPPEND` and the other kernel open flags used by `fflag` and `ES_EVENT_TYPE_AUTH_OPEN` answers (they are not the `O_*` values), and the `PROX_FDTYPE_*` values of `es_fd_t.fdtype`.

### Options
Set these at the top level of the script:

- `moones.fallback = "allow"` (default) or `"deny"`: the answer to an AUTH event when the handler fails, returns an invalid value or runs out of time. Allow means `ES_AUTH_RESULT_ALLOW`, or all flags for `ES_EVENT_TYPE_AUTH_OPEN`; deny means `ES_AUTH_RESULT_DENY`, or no flags.
- `moones.mute_self = true` (default) or `false`: whether MoonES ignores its own activity, so that printing can't cause events about itself.
- `moones.single_client = false` (default) or `true`: by default AUTH and NOTIFY events go to two Endpoint Security clients, each with its own copy of the script, so a burst of NOTIFY events can't delay AUTH answers. The script then runs twice and the copies don't share variables. Set `true` to handle everything in one copy.

### Time and memory limits
Endpoint Security kills a client that misses an AUTH deadline. MoonES gives the handler the time until the message's deadline minus a margin (a fifth of the time left, at least a second), stops the handler if it runs over, and answers with the fallback. If the handler is stuck where it can't be stopped, a watchdog answers with the fallback before the deadline. `pcall`, `xpcall` and `coroutine.resume` can't catch these stops. NOTIFY handlers get 5 seconds, loading the script and `moones.events` 10 seconds. A script may use up to 512 MiB, and `string.rep` refuses results over 64 MiB.

### Sandbox
Scripts get `assert`, `error`, `ipairs`, `next`, `pairs`, `pcall`, `print`, `select`, `tonumber`, `tostring`, `type`, `unpack`, `xpcall`, and read-only `bit`, `coroutine`, `math`, `string`, `table` and `os` (`clock`, `date`, `difftime` and `time` only). There is no file, process, module, environment or FFI access, and globals can't be set (assigning to `_` is allowed). Scripts are loaded as text only, never as bytecode.

## Common Errors

### `usage: MoonES [--allow-unsafe-script] SCRIPT`
You haven't passed the script path as a command-line argument to MoonES.

### `... must be owned by root and not writable by group or others ...`
Run `sudo chown root:wheel script.lua && sudo chmod 644 script.lua`, and make sure no directory above it is writable by others; or pass `--allow-unsafe-script` while developing.

### `moones.events is not a function` / `moones.handler is not a function`
The script doesn't define both functions.

### `moones.events()[1] = ... is not a valid event type`
`moones.events` returned something other than event type constants.

### `moones.handler failed: moones.handler must return ...`
The handler returned a value that isn't valid for that event (see the table above); MoonES answered with the fallback.

### `moones.handler failed: moones: deadline exceeded`
The handler ran out of time; MoonES answered with the fallback.

### `es_new_client(&client, ^(es_client_t *client, const es_message_t *message) { ... }) failed: 3`
You haven't entitled MoonES with [com.apple.developer.endpoint-security.client](https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.developer.endpoint-security.client?language=objc).

### `es_new_client(&client, ^(es_client_t *client, const es_message_t *message) { ... }) failed: 4`
You haven't given Full Disk Access to Terminal or the parent of MoonES.

### `es_new_client(&client, ^(es_client_t *client, const es_message_t *message) { ... }) failed: 5`
You haven't started MoonES as root.

## Development

### Requirements
1. LuaJIT 2.1 or later, installed under `/usr/local`, or built by `make LUAJIT_PREFIX=dep/luajit`.
2. Xcode 12.2 or later.

### Building
1. Replace [src/embedded.provisionprofile](src/embedded.provisionprofile) with your Provisioning Profile.
2. Optionally, create [.env](.env) and define `NOTARIZE=1` to notarize or `SIGNING_IDENTITY` to override the signing identity (`-` signs ad hoc without the entitlement).
3. Run `make`, `make pkg` for an installer, or `make test` for the layout, unit and smoke tests. `make unit-test` alone runs the binding tests in [tests/unit](tests/unit) against synthetic messages, without the entitlement or root.

### Releases
GitHub Actions builds, tests and packages MoonES on every push, and publishes a release whenever `VERSION` on `master` has no release yet. See [docs/signing.md](docs/signing.md) for signing those builds.
