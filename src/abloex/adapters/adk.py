"""Optional ADK tool; there is no direct business-function execution path here."""

import asyncio
from google.adk.tools import FunctionTool
from google.adk.tools.tool_context import ToolContext
from ..models import SecurityError, digest


def create_adk_tool(
    bound_tool, *, name="governed_action", description="Run an authorized business action"
):
    async def governed_action(arguments: dict, tool_context: ToolContext) -> dict:
        # Context is injected by ADK, not accepted as model-supplied business arguments.
        call_id = tool_context.function_call_id
        invocation = tool_context.invocation_id
        if not call_id or not invocation:
            raise SecurityError("HOST_INVOCATION_REQUIRED")
        return await asyncio.to_thread(
            bound_tool.invoke,
            arguments,
            invocation_id=digest({"invocation": invocation, "call": call_id}),
        )

    governed_action.__name__, governed_action.__doc__ = name, description
    return FunctionTool(governed_action)
