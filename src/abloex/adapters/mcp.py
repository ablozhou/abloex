"""MCP SDK v2 stdio adapter, bound to one trusted identity by the host."""

from ..models import Principal, SecurityError
from ..service import AbloEx


def create_stdio_server(service: AbloEx, principal: Principal):
    from mcp.server.mcpserver import MCPServer
    from mcp.server.mcpserver.exceptions import ToolError

    server = MCPServer(
        "AbloEx",
        instructions="Propose and execute only authorized actions. Human approval is external.",
    )

    def invoke(method, *args, **kwargs):
        try:
            return method(principal, *args, **kwargs)
        except SecurityError as exc:
            raise ToolError(exc.code) from None

    @server.tool()
    def propose_action(
        task_id: str,
        grant_id: str,
        tool: str,
        resource: str,
        arguments: dict,
        idempotency_key: str,
        expected_version: int | None = None,
    ) -> dict:
        """Propose a tool action; returned approval references do not grant approval."""
        return invoke(
            service.propose,
            task_id,
            grant_id,
            tool,
            resource,
            arguments,
            idempotency_key=idempotency_key,
            expected_version=expected_version,
        )

    @server.tool()
    def action_status(action_id: str) -> dict:
        """Read an authorized action's proposal and approval status."""
        return invoke(service.get_action, action_id)

    @server.tool()
    def execute_action(action_id: str) -> dict:
        """Execute after current authorization and any required external approval."""
        return invoke(service.execute, action_id)

    return server


def run_stdio(service: AbloEx, principal: Principal):
    create_stdio_server(service, principal).run(transport="stdio")
