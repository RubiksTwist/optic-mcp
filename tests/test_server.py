import asyncio
import sys

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client


def test_stdio_tools_and_validation(database):
    async def check():
        server = StdioServerParameters(
            command=sys.executable,
            args=["-c", "from optic_mcp.cli import main; main()", "serve", "--db", str(database)],
        )
        async with stdio_client(server) as (read, write), ClientSession(read, write) as client:
            initialized = await client.initialize()
            assert initialized.serverInfo.name == "optic"
            assert "cites vendor, date, and URL" in initialized.instructions
            assert "2 vendors" in initialized.instructions
            assert "Cisco Talos (2026-11-01), Microsoft Security (2026-12-02)" in initialized.instructions
            tools = {tool.name: tool for tool in (await client.list_tools()).tools}
            assert set(tools) == {"actor_brief", "who_uses", "whats_new", "claim_evidence", "report_counts"}
            assert tools["claim_evidence"].inputSchema["required"] == ["subject", "object"]
            assert tools["actor_brief"].inputSchema["properties"]["limit"]["default"] == 12
            brief = await client.call_tool("actor_brief", {"actor": "Birch Typhoon", "limit": 0})
            assert "and 1 more (raise limit to list them)" in brief.content[0].text
            result = await client.call_tool("report_counts", {"names": "Birch Typhoon, Demo Utility", "by": "quarter"})
            assert not result.isError
            assert "2026-Q4: 2 reports, 2 extracted, 1 linked" in result.content[0].text
            invalid = await client.call_tool("whats_new", {"since": "Invalid"})
            assert invalid.isError
            assert "since must be an ISO date" in invalid.content[0].text

    asyncio.run(asyncio.wait_for(check(), timeout=60))
