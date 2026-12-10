"""fac-mcp: stdio MCP server started by the provider CLI (as the agent account).

A thin adapter: tool list and calls are forwarded to the FAC product API with the
session's limited token. Every decision (allowed tool, arguments, approval, budget)
is made by the FAC server, so changing this process gains nothing.

usage: python -I mcp_server.py <connection.json>   {"url", "token", "cafile"}
"""
import json
import ssl
import sys
import urllib.error
import urllib.request

import anyio
import anyio.to_thread
from mcp.server import Server
from mcp.server.stdio import stdio_server
from mcp.types import CallToolResult, ListToolsResult, TextContent, Tool

CONN = json.load(open(sys.argv[1]))
TOOL_SEC = 240  # suricata -T on a proposal may take 180 s with a large rule set (keep in step with providers.py)


def _context():
    if not CONN.get("cafile"):
        return None
    # pin the certificate FAC serves (normally self-signed); the address is this machine's own
    c = ssl.create_default_context(cafile=CONN["cafile"])
    c.check_hostname = False
    c.verify_flags |= ssl.VERIFY_X509_PARTIAL_CHAIN
    return c


OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=_context()))


def api(method, path, body=None):
    req = urllib.request.Request(CONN["url"] + path, method=method,
                                 data=None if body is None else json.dumps(body).encode(),
                                 headers={"Authorization": "Bearer " + CONN["token"], "Content-Type": "application/json"})
    try:
        with OPENER.open(req, timeout=TOOL_SEC) as r:
            return True, json.load(r)
    except urllib.error.HTTPError as e:
        try:
            return False, json.load(e).get("detail", e.reason)
        except ValueError:
            return False, e.reason
    except (OSError, ValueError) as e:
        return False, f"FAC is not reachable: {e}"


async def list_tools(ctx, params):
    ok, res = await anyio.to_thread.run_sync(api, "GET", "/api/agent/tools")
    if not ok:
        raise RuntimeError(str(res))
    return ListToolsResult(tools=[Tool(name=t["name"], description=t["description"], input_schema=t["schema"]) for t in res["tools"]])


async def call_tool(ctx, params):
    ok, res = await anyio.to_thread.run_sync(api, "POST", f"/api/agent/tools/{params.name}", params.arguments or {})
    text = res if isinstance(res, str) else json.dumps(res, ensure_ascii=False)
    return CallToolResult(content=[TextContent(type="text", text=text)], is_error=not ok)


async def main():
    server = Server("fac-mcp", on_list_tools=list_tools, on_call_tool=call_tool)
    async with stdio_server() as (r, w):
        await server.run(r, w, server.create_initialization_options())


if __name__ == "__main__":
    anyio.run(main)
