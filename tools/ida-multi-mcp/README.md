# ida-multi-mcp

`ida-multi-mcp` is a local MCP proxy for running multiple isolated
`ida-mcp` upstream processes at the same time. It does not replace
`ida-mcp-rs` or its Streamable HTTP transport; it starts one upstream
`ida-mcp` stdio subprocess per proxy session so different agents or
tasks can analyze different IDBs without sharing the same active
database context.

## Why

A single `ida-mcp` process has one active IDB context. Streamable HTTP
supports multiple clients, but those clients still submit work to the
same IDA worker and active database context. This proxy is for the
separate use case where concurrent agents or tasks need independent
IDBs at the same time.

This is not a recovery fix for HTTP session lifecycle bugs. It is an
optional multi-process isolation helper.

## Tools

Session management:

- `create_session`
- `list_sessions`
- `close_session`
- `session_tools`
- `call_tool`

Common upstream passthrough tools:

- `open_idb`
- `close_idb`
- `analysis_status`
- `analyze_funcs`
- `task_status`
- `recent_operations`
- `list_functions`
- `decompile`
- `pseudocode_at`
- `idb_meta`
- `export_funcs`
- `load_debug_info`
- `open_dsc`
- `dsc_add_region`
- `dsc_add_dylib`
- `run_script`
- `tool_catalog`
- `tool_help`

## Upstream Discovery

By default, the proxy looks for `ida-mcp` in this order:

1. `IDA_MULTI_MCP_UPSTREAM`
2. `%USERPROFILE%\.cargo\bin\ida-mcp.exe` on Windows
3. `C:\Program Files\IDA Professional 9.3\ida-mcp.exe` on Windows
4. `ida-mcp.exe` or `ida-mcp` from `PATH`

Optional environment variables:

- `IDA_MULTI_MCP_UPSTREAM`
- `IDA_MULTI_MCP_UPSTREAM_ARGS_JSON`
- `IDA_MULTI_MCP_ENV_JSON`
- `IDA_MULTI_MCP_IDADIR`

`IDA_MULTI_MCP_UPSTREAM_ARGS_JSON` must be a JSON array of strings. Use
it for upstream stdio arguments only, for example:

```powershell
$env:IDA_MULTI_MCP_UPSTREAM_ARGS_JSON = '["serve"]'
```

`IDA_MULTI_MCP_ENV_JSON` must be a JSON object with string keys and
values. `env_json` passed to `create_session` overrides it for that
session.

On Windows, `IDA_MULTI_MCP_IDADIR` sets `IDADIR` for upstream
subprocesses and is prepended to `PATH` so IDA DLLs can be found.

## Usage

Create one session for sample A:

```text
create_session(name="sample-a")
open_idb(session_id="...", path="D:\\samples\\a.exe", auto_analyse=false)
```

Create another session for sample B:

```text
create_session(name="sample-b")
open_idb(session_id="...", path="D:\\samples\\b.exe", auto_analyse=false)
```

Query each session independently:

```text
decompile(session_id="sample-a-session-id", address="0x140001000")
list_functions(session_id="sample-b-session-id", filter="decrypt")
```

Run analysis in the background and poll it:

```text
analyze_funcs(session_id="...", background=true)
task_status(session_id="...", task_id="...")
```

Open a dyld shared cache module:

```text
open_dsc(
  session_id="...",
  path="/tmp/dyld_shared_cache_arm64e",
  arch="arm64e",
  module="/usr/lib/libobjc.A.dylib"
)
task_status(session_id="...", task_id="...")
```

Run IDAPython in one isolated session:

```text
run_script(session_id="...", code="print(idc.get_inf_attr(idc.INF_PROCNAME))")
```

Call an upstream tool that is not explicitly wrapped:

```text
call_tool(
  session_id="...",
  tool_name="find_string",
  arguments_json="{\"pattern\":\"license\"}"
)
```

## Quick Check

```powershell
python server.py --list-tools
```

## Notes

This proxy only provides multi-process isolation for static/headless
analysis through `ida-mcp-rs`. It does not add new IDA debugger APIs by
itself.

Use `close_session` when finished. It best-effort calls
`close_idb(force=true)` in the upstream session before terminating the
subprocess.
