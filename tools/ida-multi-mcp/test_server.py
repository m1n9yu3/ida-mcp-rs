import asyncio
import importlib.util
import json
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch


MODULE_PATH = Path(__file__).with_name("server.py")
SPEC = importlib.util.spec_from_file_location("ida_multi_server_under_test", MODULE_PATH)
server = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
SPEC.loader.exec_module(server)


class FakeContent:
    def __init__(self, text):
        self.text = text
        self.type = "text"

    def model_dump(self, **_kwargs):
        return {"type": self.type, "text": self.text}


class FakeCallResult:
    def __init__(self, payload=None, *, is_error=False, structured=None):
        self.content = [FakeContent(json.dumps(payload or {}, separators=(",", ":")))]
        self.isError = is_error
        self.structuredContent = structured


class FakeTool:
    def __init__(self, name):
        self.name = name

    def model_dump(self, **_kwargs):
        return {"name": self.name, "description": f"{self.name} help"}


class FakeInitResult:
    def model_dump(self, **_kwargs):
        return {
            "protocolVersion": "2025-06-18",
            "serverInfo": {"name": "fake-ida-mcp", "version": "9.3.test"},
        }


class FakeClientSession:
    def __init__(self, *_args, **_kwargs):
        self.calls = []

    async def __aenter__(self):
        return self

    async def __aexit__(self, *_args):
        return False

    async def initialize(self):
        return FakeInitResult()

    async def list_tools(self):
        return SimpleNamespace(
            tools=[
                FakeTool("open_idb"),
                FakeTool("close_idb"),
                FakeTool("tool_help"),
                FakeTool("list_functions"),
                FakeTool("idb_meta"),
            ]
        )

    async def call_tool(self, name, arguments):
        self.calls.append((name, dict(arguments)))
        if name == "open_idb":
            return FakeCallResult(
                {
                    "input_file_path": arguments["path"],
                    "function_count": 2,
                    "close_token": "fake-close-token",
                }
            )
        if name == "close_idb":
            return FakeCallResult({"closed": True, "token": arguments.get("token")})
        if name == "tool_help":
            return FakeCallResult({"name": arguments["name"], "schema": {}})
        if name == "list_functions":
            return FakeCallResult({"functions": [{"name": "main"}, {"name": "helper"}]})
        if name == "idb_meta":
            return FakeCallResult({"function_count": 2})
        return FakeCallResult({"tool": name, "arguments": arguments})


class FakeStdioContext:
    async def __aenter__(self):
        return object(), object()

    async def __aexit__(self, *_args):
        return False


def fake_stdio_client(_server, **_kwargs):
    return FakeStdioContext()


class IdaMultiServerTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        async with server._SESSIONS_LOCK:
            server._SESSIONS.clear()

    async def asyncTearDown(self):
        async with server._SESSIONS_LOCK:
            server._SESSIONS.clear()

    async def test_argument_decoding(self):
        self.assertEqual(server._decode_call_arguments(arguments={"a": 1}), {"a": 1})
        self.assertEqual(server._decode_call_arguments(arguments_json='{"a":1}'), {"a": 1})
        self.assertEqual(server._decode_call_arguments(arguments_json='"{\\"a\\":1}"'), {"a": 1})
        with self.assertRaises(ValueError):
            server._decode_call_arguments(arguments={"a": 1}, arguments_json='{"b":2}')
        with self.assertRaises(ValueError):
            server._decode_call_arguments(arguments_json="[1,2]")

    async def test_env_and_path_discovery(self):
        with patch.object(server, "_existing_path", return_value=None), patch.object(
            server.shutil, "which", return_value="C:/tools/ida-mcp.exe"
        ):
            self.assertEqual(server._find_upstream_command("ida-mcp"), "C:/tools/ida-mcp.exe")

        self.assertEqual(
            server._parse_json_object('{"A":"B"}', "env_json"),
            {"A": "B"},
        )
        self.assertEqual(
            server._parse_json_string_list('["serve"]', "args"),
            ["serve"],
        )
        with self.assertRaises(ValueError):
            server._parse_json_object('{"A":1}', "env_json")
        with self.assertRaises(ValueError):
            server._parse_json_string_list('["serve",1]', "args")

    async def test_session_lifecycle_and_wrappers(self):
        with patch.object(server, "_find_upstream_command", return_value="fake-ida-mcp"), patch.object(
            server, "stdio_client", side_effect=fake_stdio_client
        ), patch.object(server, "ClientSession", FakeClientSession):
            created = await server.create_session(
                name="unit",
                env_json='{"UNIT_ENV":"1"}',
                upstream_args_json='["serve"]',
            )
            session_id = created["session_id"]
            self.assertEqual(created["name"], "unit")
            self.assertEqual(created["tool_count"], 5)
            self.assertEqual(created["server_name"], "fake-ida-mcp")

            listed = await server.list_sessions()
            self.assertEqual(listed["count"], 1)

            opened = await server.open_idb(
                session_id=session_id,
                path="relative.bin",
                auto_analyse=False,
                timeout_secs=1,
            )
            self.assertFalse(opened["is_error"])
            self.assertEqual(opened["parsed"]["function_count"], 2)

            tools = await server.session_tools(session_id)
            self.assertEqual(tools["count"], 5)

            help_result = await server.tool_help(session_id, "open_idb")
            self.assertEqual(help_result["parsed"]["name"], "open_idb")

            funcs = await server.list_functions(session_id, limit=10)
            self.assertEqual(funcs["parsed"]["functions"][0]["name"], "main")

            close_alias = await server.close_idb(session_id, close_token="alias-token")
            self.assertEqual(close_alias["parsed"]["token"], "alias-token")

            closed = await server.close_session(session_id, close_idb_timeout_secs=5)
            self.assertTrue(closed["ok"])
            self.assertEqual(closed["close_idb_cleanup"]["result"]["tool_name"], "close_idb")

            listed_after = await server.list_sessions()
            self.assertEqual(listed_after["count"], 0)

    async def test_close_session_timeout_cancels_upstream(self):
        session_id = "timeout-session"
        queue = asyncio.Queue()
        task = asyncio.create_task(asyncio.sleep(60))
        fake_session = server.IdaProxySession(
            session_id=session_id,
            name="timeout",
            queue=queue,
            task=task,
            upstream_command="fake",
            upstream_args=[],
            cwd=None,
            env_overrides={},
            created_at=server._utcnow_iso(),
            last_used_at=server._utcnow_iso(),
            server_info={},
        )
        await server._register_session(fake_session)

        closed = await server.close_session(session_id, close_idb_timeout_secs=1)
        self.assertEqual(closed["closed"], "cancelled_upstream")
        self.assertEqual(closed["close_idb_cleanup"]["error"], "close_idb cleanup timed out")
        self.assertTrue(task.cancelled())


if __name__ == "__main__":
    unittest.main()
