"""Explicit owner-authorized, foreground-only agent execution."""

class AgentExecutionError(RuntimeError):
    pass


def execute_once(lifecycle, orchestrator, transport, owner_approved=False):
    if owner_approved is not True:
        raise AgentExecutionError(
            "Explicit owner approval is required."
        )

    if not lifecycle.start(owner_approved=True):
        raise AgentExecutionError(
            "Agent lifecycle could not start."
        )

    try:
        result = orchestrator.collect_enabled(
            owner_authorized=True
        )

        if not isinstance(result, dict):
            raise AgentExecutionError(
                "Collection returned an invalid result."
            )

        transport.send(
            result,
            owner_authorized=True
        )

        return result

    finally:
        lifecycle.stop()
