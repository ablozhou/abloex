"""An action reference survives checkpoints; resume values are never authorization."""

from typing import TypedDict
from ..models import Principal
from ..service import AbloEx


class ActionState(TypedDict, total=False):
    action_id: str
    execution: dict


def build_action_graph(service: AbloEx, principal: Principal, checkpointer):
    from langgraph.graph import END, START, StateGraph
    from langgraph.types import interrupt

    def execute(state: ActionState):
        action = service.get_action(principal, state["action_id"])
        approval = action["approval"]
        if approval and approval["status"] != "APPROVED":
            interrupt(
                {
                    "action_id": action["action_id"],
                    "approval_id": approval["id"],
                    "digest": action["digest"],
                    "instruction": "An authenticated reviewer must approve through AbloEx.",
                }
            )
        # The interrupt return value (even {'approved': True}) is deliberately ignored.
        return {"execution": service.execute(principal, state["action_id"])}

    graph = StateGraph(ActionState)
    graph.add_node("controlled_action", execute)
    graph.add_edge(START, "controlled_action")
    graph.add_edge("controlled_action", END)
    return graph.compile(checkpointer=checkpointer)
