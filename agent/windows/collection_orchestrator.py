from datetime import datetime, timezone

from agent.windows.permissions import EXPECTED_SCOPES
from agent.windows.telemetry_dispatcher import TelemetryDispatcher
from agent.windows.collection_result_validator import validate_collection_result

from agent.windows.system_telemetry import collect_system_information
from agent.windows.process_telemetry import collect_process_information
from agent.windows.network_telemetry import collect_network_information
from agent.windows.event_log_telemetry import collect_event_logs
from agent.windows.usb_telemetry import collect_usb_information
from agent.windows.persistence_telemetry import collect_persistence_information
from agent.windows.security_telemetry import collect_security_information
from agent.windows.investigation_timeline_telemetry import InvestigationTimelineTelemetry
from agent.windows.endpoint_evidence_telemetry import EndpointEvidenceTelemetry


class CollectionOrchestrationError(Exception):
    """Raised when collection orchestration is not authorized."""


class CollectionOrchestrator:

    COLLECTOR_MAP = {
        "system_information": collect_system_information,
        "process_information": collect_process_information,
        "network_information": collect_network_information,
        "windows_event_logs": collect_event_logs,
        "usb_device_metadata": collect_usb_information,
        "persistence_metadata": collect_persistence_information,
        "security_configuration": collect_security_information,
    }

    RESTRICTED_SCOPES = frozenset({
        "investigation_timeline",
        "endpoint_evidence",
    })

    def __init__(self, lifecycle, dispatcher=None):
        self.lifecycle = lifecycle

        if dispatcher is None:
            dispatcher = TelemetryDispatcher(
                lifecycle,
                collectors=self.COLLECTOR_MAP,
            )

        if not isinstance(dispatcher, TelemetryDispatcher):
            raise TypeError("Invalid telemetry dispatcher.")

        if dispatcher.lifecycle is not lifecycle:
            raise ValueError("Dispatcher lifecycle mismatch.")

        self.dispatcher = dispatcher

    def collect_enabled(self, owner_authorized=False):

        if owner_authorized is not True:
            raise CollectionOrchestrationError(
                "Explicit owner authorization is required."
            )

        if self.lifecycle.state != self.lifecycle.RUNNING:
            raise CollectionOrchestrationError(
                "Agent must be RUNNING before collection."
            )

        enabled = self.lifecycle.enabled_permissions
        unknown = set(enabled) - EXPECTED_SCOPES

        if unknown:
            raise CollectionOrchestrationError(
                "Unknown permission scope detected."
            )

        telemetry_data = {}
        collection_timestamps = {}
        collected_scopes = []
        failed_scopes = []

        for scope in sorted(enabled):

            if scope in self.RESTRICTED_SCOPES:
                continue

            timestamp = datetime.now(timezone.utc).isoformat()

            try:
                result = self.dispatcher.collect(scope)

                telemetry_data[scope] = result
                collection_timestamps[scope] = timestamp
                collected_scopes.append(scope)

            except Exception as exc:
                failed_scopes.append({
                    "scope": scope,
                    "error_type": type(exc).__name__,
                })

        evidence_package = None

        if telemetry_data and "investigation_timeline" in enabled:
            try:
                timeline_builder = InvestigationTimelineTelemetry(
                    self.lifecycle
                )

                timeline = timeline_builder.build(
                    telemetry_data,
                    collection_timestamps,
                )

                telemetry_data["investigation_timeline"] = timeline
                collection_timestamps["investigation_timeline"] = (
                    datetime.now(timezone.utc).isoformat()
                )

            except Exception as exc:
                failed_scopes.append({
                    "scope": "investigation_timeline",
                    "error_type": type(exc).__name__,
                })

        if telemetry_data and "endpoint_evidence" in enabled:
            try:
                evidence_builder = EndpointEvidenceTelemetry(
                    self.lifecycle
                )

                evidence_package = evidence_builder.build_package(
                    telemetry_data
                )


            except Exception as exc:
                failed_scopes.append({
                    "scope": "endpoint_evidence",
                    "error_type": type(exc).__name__,
                })

        if failed_scopes and collected_scopes:
            status = "PARTIAL"
        elif failed_scopes:
            status = "FAILED"
        elif collected_scopes:
            status = "SUCCESS"
        else:
            status = "NO_AUTHORIZED_SCOPES"

        result = {
            "collection_timestamp": datetime.now(
                timezone.utc
            ).isoformat(),
            "collection_status": status,
            "collected_scopes": collected_scopes,
            "failed_scopes": failed_scopes,
            "telemetry_data": telemetry_data,
            "collection_timestamps": collection_timestamps,
        }

        if evidence_package is not None:
            result["evidence_package"] = evidence_package

        result = result
        validate_collection_result(result)
        return result
