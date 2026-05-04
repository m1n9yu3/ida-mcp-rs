import argparse
import asyncio
import json
import os
import shutil
import sys
import uuid
from contextlib import AsyncExitStack
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import anyio
from mcp import ClientSession, Implementation, StdioServerParameters
from mcp.client.stdio import stdio_client
from mcp.server import FastMCP

VERSION = "0.1.0"
DEFAULT_UPSTREAM_NAMES = ["ida-mcp.exe", "ida-mcp"]
DEFAULT_WINDOWS_IDA_DIR = r"C:\Program Files\IDA Professional 9.3"
DEFAULT_WINDOWS_UPSTREAM_PATHS = [
    str(Path.home() / ".cargo" / "bin" / "ida-mcp.exe"),
    DEFAULT_WINDOWS_IDA_DIR + r"\ida-mcp.exe",
]
EXPLICIT_TOOLS = [
    "create_session",
    "list_sessions",
    "close_session",
    "session_tools",
    "call_tool",
    "tool_catalog",
    "tool_help",
    "open_idb",
    "close_idb",
    "analysis_status",
    "analyze_funcs",
    "task_status",
    "recent_operations",
    "list_functions",
    "decompile",
    "pseudocode_at",
    "idb_meta",
    "export_funcs",
    "load_debug_info",
    "open_dsc",
    "dsc_add_region",
    "dsc_add_dylib",
    "run_script",
]

mcp = FastMCP("ida-multi-mcp")


def _env(name: str, default: str | None = None) -> str | None:
    value = os.environ.get(name)
    return value if value not in (None, "") else default


def _utcnow_iso() -> str:
    return datetime.now(UTC).isoformat()


def _expand_path(path: str) -> str:
    return str(Path(os.path.expandvars(os.path.expanduser(path))).resolve())


def _existing_path(path: str) -> str | None:
    resolved = _expand_path(path)
    return resolved if Path(resolved).exists() else None


def _find_upstream_command(explicit: str | None = None) -> str:
    configured = explicit or _env("IDA_MULTI_MCP_UPSTREAM")
    if configured:
        resolved = _existing_path(configured)
        if resolved:
            return resolved
        discovered = shutil.which(configured)
        if discovered:
            return discovered

    for candidate in DEFAULT_WINDOWS_UPSTREAM_PATHS:
        if Path(candidate).exists():
            return candidate

    for name in DEFAULT_UPSTREAM_NAMES:
        discovered = shutil.which(name)
        if discovered:
            return discovered

    raise FileNotFoundError(
        "ida-mcp upstream not found. Set IDA_MULTI_MCP_UPSTREAM or install ida-mcp-rs."
    )


def _parse_json_object(value: str | None, label: str) -> dict[str, str]:
    if not value:
        return {}
    parsed = json.loads(value)
    if not isinstance(parsed, dict) or not all(isinstance(k, str) and isinstance(v, str) for k, v in parsed.items()):
        raise ValueError(f"{label} must be a JSON object with string keys and string values.")
    return parsed


def _parse_json_string_list(value: str | None, label: str) -> list[str]:
    if not value:
        return []
    parsed = json.loads(value)
    if not isinstance(parsed, list) or not all(isinstance(item, str) for item in parsed):
        raise ValueError(f"{label} must be a JSON array of strings.")
    return parsed


def _serialize_content_item(item: Any) -> dict[str, Any]:
    if hasattr(item, "model_dump"):
        return item.model_dump(mode="json", exclude_none=True)
    return {"type": getattr(item, "type", "unknown"), "repr": repr(item)}


def _maybe_parse_text_payload(content: list[dict[str, Any]]) -> Any:
    text_items = [item.get("text", "") for item in content if item.get("type") == "text"]
    if len(text_items) != 1:
        return None
    text = text_items[0].strip()
    if not text:
        return None
    if text[0] not in "[{":
        return None
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        return None


def _normalize_call_result(result: Any) -> dict[str, Any]:
    content = [_serialize_content_item(item) for item in result.content]
    parsed = result.structuredContent if result.structuredContent is not None else _maybe_parse_text_payload(content)
    return {
        "is_error": result.isError,
        "parsed": parsed,
        "structured_content": result.structuredContent,
        "content": content,
    }


def _compact_args(arguments: dict[str, Any] | None) -> dict[str, Any]:
    return {key: value for key, value in (arguments or {}).items() if value is not None}


def _decode_call_arguments(
    *,
    arguments: Any | None = None,
    arguments_json: Any | None = None,
) -> dict[str, Any]:
    if arguments is not None and arguments_json is not None:
        raise ValueError("Provide either arguments or arguments_json, not both.")

    raw = arguments if arguments is not None else arguments_json
    if raw is None:
        return {}
    if isinstance(raw, dict):
        return raw
    if isinstance(raw, str):
        text = raw.strip()
        if not text:
            return {}
        parsed: Any = json.loads(text)
        if isinstance(parsed, str):
            parsed = json.loads(parsed)
        if isinstance(parsed, dict):
            return parsed
        raise ValueError("arguments_json must decode to a JSON object.")

    raise ValueError("arguments must be a JSON object, or arguments_json must be a JSON object string.")


@dataclass
class IdaProxySession:
    session_id: str
    name: str | None
    queue: asyncio.Queue["UpstreamRequest"]
    task: asyncio.Task[None]
    upstream_command: str
    upstream_args: list[str]
    cwd: str | None
    env_overrides: dict[str, str]
    created_at: str
    last_used_at: str
    server_info: dict[str, Any]
    tools: list[dict[str, Any]] = field(default_factory=list)
    active_idb_path: str | None = None
    last_error: str | None = None


@dataclass
class UpstreamRequest:
    kind: str
    future: asyncio.Future[Any]
    tool_name: str | None = None
    arguments: dict[str, Any] | None = None


def _set_future_result(future: asyncio.Future[Any], value: Any) -> None:
    if not future.done():
        future.set_result(value)


def _set_future_exception(future: asyncio.Future[Any], exc: Exception) -> None:
    if not future.done():
        future.set_exception(exc)


_SESSIONS: dict[str, IdaProxySession] = {}
_SESSIONS_LOCK = anyio.Lock()


def _session_summary(session: IdaProxySession) -> dict[str, Any]:
    server_info = session.server_info.get("serverInfo") or {}
    return {
        "session_id": session.session_id,
        "name": session.name,
        "created_at": session.created_at,
        "last_used_at": session.last_used_at,
        "upstream_command": session.upstream_command,
        "upstream_args": session.upstream_args,
        "cwd": session.cwd,
        "active_idb_path": session.active_idb_path,
        "last_error": session.last_error,
        "protocol_version": session.server_info.get("protocolVersion"),
        "server_name": server_info.get("name"),
        "server_version": server_info.get("version"),
        "tool_count": len(session.tools),
    }


async def _register_session(session: IdaProxySession) -> None:
    async with _SESSIONS_LOCK:
        _SESSIONS[session.session_id] = session


async def _pop_session(session_id: str) -> IdaProxySession:
    async with _SESSIONS_LOCK:
        session = _SESSIONS.pop(session_id, None)
    if session is None:
        raise KeyError(f"Unknown session_id: {session_id}")
    return session


async def _get_session(session_id: str) -> IdaProxySession:
    async with _SESSIONS_LOCK:
        session = _SESSIONS.get(session_id)
    if session is None:
        raise KeyError(f"Unknown session_id: {session_id}")
    return session


async def _call_upstream(session_id: str, tool_name: str, arguments: dict[str, Any] | None = None) -> dict[str, Any]:
    session = await _get_session(session_id)
    payload = _compact_args(arguments)
    loop = asyncio.get_running_loop()
    future: asyncio.Future[Any] = loop.create_future()
    await session.queue.put(
        UpstreamRequest(kind="call", tool_name=tool_name, arguments=payload, future=future)
    )
    return await future


async def _run_upstream_session(
    *,
    ready: asyncio.Future[dict[str, Any]],
    queue: asyncio.Queue[UpstreamRequest],
    name: str | None,
    command: str,
    args: list[str],
    cwd: str | None,
    env_overrides: dict[str, str],
    env: dict[str, str],
) -> None:
    stack = AsyncExitStack()
    session: IdaProxySession | None = None
    try:
        server = StdioServerParameters(
            command=command,
            args=args,
            env=env,
            cwd=_expand_path(cwd) if cwd else None,
            encoding="utf-8",
            encoding_error_handler="replace",
        )
        read_stream, write_stream = await stack.enter_async_context(stdio_client(server, errlog=sys.stderr))
        client = await stack.enter_async_context(
            ClientSession(
                read_stream,
                write_stream,
                client_info=Implementation(name="ida-multi-mcp", version=VERSION),
            )
        )
        init_result = await client.initialize()
        tools_result = await client.list_tools()
        session = IdaProxySession(
            session_id=uuid.uuid4().hex,
            name=name,
            queue=queue,
            task=asyncio.current_task(),
            upstream_command=command,
            upstream_args=args,
            cwd=_expand_path(cwd) if cwd else None,
            env_overrides=env_overrides,
            created_at=_utcnow_iso(),
            last_used_at=_utcnow_iso(),
            server_info=init_result.model_dump(mode="json", exclude_none=True),
            tools=[tool.model_dump(mode="json", exclude_none=True) for tool in tools_result.tools],
        )
        await _register_session(session)
        ready.set_result(_session_summary(session))

        while True:
            request = await queue.get()
            if request.kind == "close":
                _set_future_result(request.future, {"ok": True, "session_id": session.session_id})
                break
            if request.kind != "call" or request.tool_name is None:
                _set_future_exception(request.future, ValueError(f"Unknown upstream request kind: {request.kind}"))
                continue

            try:
                payload = _compact_args(request.arguments)
                result = await client.call_tool(request.tool_name, payload)
                session.last_used_at = _utcnow_iso()
                if not result.isError and request.tool_name == "open_idb":
                    session.active_idb_path = payload.get("path")
                if not result.isError and request.tool_name == "close_idb":
                    session.active_idb_path = None
                if result.isError:
                    session.last_error = json.dumps(_normalize_call_result(result), ensure_ascii=False)
                _set_future_result(
                    request.future,
                    {
                        "session_id": session.session_id,
                        "tool_name": request.tool_name,
                        **_normalize_call_result(result),
                    },
                )
            except Exception as exc:
                _set_future_exception(request.future, exc)
    except Exception as exc:
        if not ready.done():
            ready.set_exception(exc)
    finally:
        if session is not None:
            async with _SESSIONS_LOCK:
                if _SESSIONS.get(session.session_id) is session:
                    _SESSIONS.pop(session.session_id, None)
        await stack.aclose()


async def _create_upstream_session(
    *,
    name: str | None,
    upstream_command: str | None,
    upstream_args_json: str | None,
    cwd: str | None,
    env_json: str | None,
) -> dict[str, Any]:
    command = _find_upstream_command(upstream_command)
    args = _parse_json_string_list(upstream_args_json or _env("IDA_MULTI_MCP_UPSTREAM_ARGS_JSON"), "upstream_args_json")
    env_overrides = _parse_json_object(env_json or _env("IDA_MULTI_MCP_ENV_JSON"), "env_json")
    env = os.environ.copy()
    env.update(env_overrides)
    env.setdefault("PYTHONIOENCODING", "utf-8")
    if os.name == "nt":
        ida_dir = env.get("IDA_MULTI_MCP_IDADIR") or env.get("IDADIR") or DEFAULT_WINDOWS_IDA_DIR
        if env.get("IDA_MULTI_MCP_IDADIR"):
            env["IDADIR"] = ida_dir
        else:
            env.setdefault("IDADIR", ida_dir)
        path_entries = env.get("PATH", "").split(os.pathsep) if env.get("PATH") else []
        if ida_dir and ida_dir not in path_entries:
            env["PATH"] = os.pathsep.join([ida_dir, *path_entries]) if path_entries else ida_dir

    loop = asyncio.get_running_loop()
    ready: asyncio.Future[dict[str, Any]] = loop.create_future()
    queue: asyncio.Queue[UpstreamRequest] = asyncio.Queue()
    task = asyncio.create_task(
        _run_upstream_session(
            ready=ready,
            queue=queue,
            name=name,
            command=command,
            args=args,
            cwd=cwd,
            env_overrides=env_overrides,
            env=env,
        )
    )
    try:
        return await ready
    except Exception:
        task.cancel()
        raise


@mcp.tool()
async def create_session(
    name: str | None = None,
    upstream_command: str | None = None,
    upstream_args_json: str | None = None,
    cwd: str | None = None,
    env_json: str | None = None,
) -> dict[str, Any]:
    """Create a dedicated upstream ida-mcp session backed by its own stdio subprocess."""
    return await _create_upstream_session(
        name=name,
        upstream_command=upstream_command,
        upstream_args_json=upstream_args_json,
        cwd=cwd,
        env_json=env_json,
    )


@mcp.tool()
async def list_sessions() -> dict[str, Any]:
    """List active ida-multi-mcp sessions."""
    async with _SESSIONS_LOCK:
        sessions = [_session_summary(session) for session in _SESSIONS.values()]
    sessions.sort(key=lambda item: item["created_at"], reverse=True)
    return {"count": len(sessions), "sessions": sessions}


@mcp.tool()
async def close_session(session_id: str, close_idb_timeout_secs: int | None = 30) -> dict[str, Any]:
    """Close an upstream ida-mcp session and release its subprocess."""
    session = await _get_session(session_id)
    cleanup: dict[str, Any] = {"attempted": True}
    cleanup_timed_out = False
    try:
        close_call = _call_upstream(session_id, "close_idb", {"force": True})
        timeout = close_idb_timeout_secs if close_idb_timeout_secs and close_idb_timeout_secs > 0 else None
        cleanup["result"] = await asyncio.wait_for(close_call, timeout=timeout)
    except TimeoutError:
        cleanup["error"] = "close_idb cleanup timed out"
        cleanup_timed_out = True
    except Exception as exc:
        cleanup["error"] = str(exc)
    session = await _pop_session(session_id)
    if cleanup_timed_out:
        session.task.cancel()
        try:
            await session.task
        except asyncio.CancelledError:
            pass
        return {
            "ok": True,
            "session_id": session.session_id,
            "closed": "cancelled_upstream",
            "close_idb_cleanup": cleanup,
        }

    loop = asyncio.get_running_loop()
    future: asyncio.Future[Any] = loop.create_future()
    await session.queue.put(UpstreamRequest(kind="close", future=future))
    result = await future
    await session.task
    if isinstance(result, dict):
        result["close_idb_cleanup"] = cleanup
    return result


@mcp.tool()
async def session_tools(session_id: str) -> dict[str, Any]:
    """List upstream tool metadata for a session."""
    session = await _get_session(session_id)
    return {"session_id": session_id, "count": len(session.tools), "tools": session.tools}


@mcp.tool()
async def call_tool(
    session_id: str,
    tool_name: str,
    arguments_json: Any | None = None,
    arguments: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Call any upstream ida-mcp tool using either an object payload or a JSON object string."""
    payload = _decode_call_arguments(arguments=arguments, arguments_json=arguments_json)
    return await _call_upstream(session_id, tool_name, payload)


@mcp.tool()
async def tool_catalog(
    session_id: str,
    category: str | None = None,
    limit: int | None = None,
    query: str | None = None,
) -> dict[str, Any]:
    """Proxy the upstream tool_catalog tool for a specific session."""
    return await _call_upstream(
        session_id,
        "tool_catalog",
        {"category": category, "limit": limit, "query": query},
    )


@mcp.tool()
async def tool_help(session_id: str, name: str) -> dict[str, Any]:
    """Proxy the upstream tool_help tool for a specific session."""
    return await _call_upstream(session_id, "tool_help", {"name": name})


@mcp.tool()
async def open_idb(
    session_id: str,
    path: str,
    auto_analyse: bool | None = None,
    debug_info_path: str | None = None,
    debug_info_verbose: bool | None = None,
    file_type: str | None = None,
    force: bool | None = None,
    load_debug_info: bool | None = None,
    timeout_secs: int | None = None,
) -> dict[str, Any]:
    """Open an IDA database or raw binary inside a specific session."""
    return await _call_upstream(
        session_id,
        "open_idb",
        {
            "path": _expand_path(path),
            "auto_analyse": auto_analyse,
            "debug_info_path": _expand_path(debug_info_path) if debug_info_path else None,
            "debug_info_verbose": debug_info_verbose,
            "file_type": file_type,
            "force": force,
            "load_debug_info": load_debug_info,
            "timeout_secs": timeout_secs,
        },
    )


@mcp.tool()
async def close_idb(
    session_id: str,
    close_token: str | None = None,
    token: str | None = None,
    force: bool | None = None,
) -> dict[str, Any]:
    """Close the current IDB inside a specific session."""
    return await _call_upstream(session_id, "close_idb", {"token": close_token or token, "force": force})


@mcp.tool()
async def analysis_status(session_id: str) -> dict[str, Any]:
    """Get auto-analysis status for a specific session."""
    return await _call_upstream(session_id, "analysis_status", {})


@mcp.tool()
async def analyze_funcs(
    session_id: str,
    background: bool | None = None,
    timeout_secs: int | None = None,
) -> dict[str, Any]:
    """Run IDA auto-analysis inside a specific session."""
    return await _call_upstream(
        session_id,
        "analyze_funcs",
        {"background": background, "timeout_secs": timeout_secs},
    )


@mcp.tool()
async def task_status(session_id: str, task_id: str) -> dict[str, Any]:
    """Check a background task inside a specific session."""
    return await _call_upstream(session_id, "task_status", {"task_id": task_id})


@mcp.tool()
async def recent_operations(session_id: str, limit: int | None = None) -> dict[str, Any]:
    """Get recent foreground operations for a specific session."""
    return await _call_upstream(session_id, "recent_operations", {"limit": limit})


@mcp.tool()
async def list_functions(
    session_id: str,
    filter: str | None = None,
    limit: int | None = None,
    offset: int | None = None,
    timeout_secs: int | None = None,
) -> dict[str, Any]:
    """List functions from the currently open IDB for a specific session."""
    return await _call_upstream(
        session_id,
        "list_functions",
        {
            "filter": filter,
            "limit": limit,
            "offset": offset,
            "timeout_secs": timeout_secs,
        },
    )


@mcp.tool()
async def decompile(session_id: str, address: str) -> dict[str, Any]:
    """Decompile a function in a specific session."""
    return await _call_upstream(session_id, "decompile", {"address": address})


@mcp.tool()
async def pseudocode_at(session_id: str, address: str, end_address: str | None = None) -> dict[str, Any]:
    """Get pseudocode for an address or range in a specific session."""
    return await _call_upstream(
        session_id,
        "pseudocode_at",
        {"address": address, "end_address": end_address},
    )


@mcp.tool()
async def idb_meta(session_id: str) -> dict[str, Any]:
    """Get IDB metadata for a specific session."""
    return await _call_upstream(session_id, "idb_meta", {})


@mcp.tool()
async def export_funcs(
    session_id: str,
    addrs: str | None = None,
    format: str | None = None,
    limit: int | None = None,
    offset: int | None = None,
) -> dict[str, Any]:
    """Export functions for a specific session."""
    return await _call_upstream(
        session_id,
        "export_funcs",
        {"addrs": addrs, "format": format, "limit": limit, "offset": offset},
    )


@mcp.tool()
async def load_debug_info(session_id: str, path: str | None = None, verbose: bool | None = None) -> dict[str, Any]:
    """Load external debug info for a specific session."""
    return await _call_upstream(
        session_id,
        "load_debug_info",
        {"path": _expand_path(path) if path else None, "verbose": verbose},
    )


@mcp.tool()
async def open_dsc(
    session_id: str,
    path: str,
    arch: str,
    module: str,
    frameworks: list[str] | None = None,
    ida_version: int | None = None,
    log_path: str | None = None,
) -> dict[str, Any]:
    """Open a dyld_shared_cache module inside a specific session."""
    return await _call_upstream(
        session_id,
        "open_dsc",
        {
            "path": _expand_path(path),
            "arch": arch,
            "module": module,
            "frameworks": frameworks,
            "ida_version": ida_version,
            "log_path": _expand_path(log_path) if log_path else None,
        },
    )


@mcp.tool()
async def dsc_add_region(session_id: str, address: str, timeout_secs: int | None = None) -> dict[str, Any]:
    """Load an extra DSC memory region for a specific session."""
    return await _call_upstream(
        session_id,
        "dsc_add_region",
        {"address": address, "timeout_secs": timeout_secs},
    )


@mcp.tool()
async def dsc_add_dylib(session_id: str, module: str, timeout_secs: int | None = None) -> dict[str, Any]:
    """Load an extra dylib from a DSC for a specific session."""
    return await _call_upstream(
        session_id,
        "dsc_add_dylib",
        {"module": module, "timeout_secs": timeout_secs},
    )


@mcp.tool()
async def run_script(
    session_id: str,
    code: str | None = None,
    file: str | None = None,
    timeout_secs: int | None = None,
) -> dict[str, Any]:
    """Run IDAPython code or a .py file inside a specific session."""
    return await _call_upstream(
        session_id,
        "run_script",
        {
            "code": code,
            "file": _expand_path(file) if file else None,
            "timeout_secs": timeout_secs,
        },
    )


def main() -> None:
    parser = argparse.ArgumentParser(description="IDA multi-session MCP proxy")
    parser.add_argument("--list-tools", action="store_true", help="Print available tools and exit")
    parser.add_argument("--version", action="store_true", help="Print version and exit")
    parser.add_argument(
        "--transport",
        choices=("stdio", "sse", "streamable-http"),
        default="stdio",
        help="MCP transport to use",
    )
    parser.add_argument(
        "--mount-path",
        default=None,
        help="Optional mount path for SSE or streamable-http transport",
    )
    args, unknown = parser.parse_known_args()

    if args.version:
        print(VERSION)
        return

    if args.list_tools:
        for name in EXPLICIT_TOOLS:
            print(name)
        return

    if unknown:
        print(
            f"[ida-multi-mcp] ignoring unknown CLI args: {' '.join(unknown)}",
            file=sys.stderr,
        )

    mcp.run(args.transport, mount_path=args.mount_path)


if __name__ == "__main__":
    main()
