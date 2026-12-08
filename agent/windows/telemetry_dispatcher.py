from agent.windows.permissions import EXPECTED_SCOPES


class TelemetryDispatchError(Exception):
    """Raised when telemetry dispatch is not authorized."""


class TelemetryDispatcher:

    RESTRICTED_SCOPES = frozenset({
        "endpoint_evidence",
        "investigation_timeline",
    })

    def __init__(self, lifecycle, collectors=None):
        self.lifecycle = lifecycle
        self.collectors = {}

        if collectors is None:
            collectors = {}

        if not isinstance(collectors, dict):
            raise TypeError("Collectors must be provided as a dictionary.")

        for scope, collector in collectors.items():
            if scope not in EXPECTED_SCOPES:
                raise ValueError(f"Unknown telemetry scope: {scope}")

            if scope in self.RESTRICTED_SCOPES:
                raise ValueError(
                    f"Scope requires a dedicated implementation: {scope}"
                )

            if not callable(collector):
                raise TypeError(
                    f"Collector for {scope} must be callable."
                )

            self.collectors[scope] = collector

    def collect(self, scope):

        if scope not in EXPECTED_SCOPES:
            raise TelemetryDispatchError(
                f"Unknown telemetry scope: {scope}"
            )

        if self.lifecycle.state != self.lifecycle.RUNNING:
            raise TelemetryDispatchError(
                "Agent must be RUNNING before telemetry collection."
            )

        if scope not in self.lifecycle.enabled_permissions:
            raise TelemetryDispatchError(
                f"Permission not enabled: {scope}"
            )

        if scope in self.RESTRICTED_SCOPES:
            raise TelemetryDispatchError(
                f"Dedicated implementation required: {scope}"
            )

        collector = self.collectors.get(scope)

        if collector is None:
            raise TelemetryDispatchError(
                f"No collector registered for: {scope}"
            )

        return collector()
