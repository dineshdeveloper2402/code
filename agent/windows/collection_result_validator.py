import uuid
from datetime import datetime

from agent.windows.permissions import EXPECTED_SCOPES


class CollectionResultValidationError(Exception):
    """Raised when collection output is invalid."""


COLLECTABLE_SCOPES = EXPECTED_SCOPES - {
    "investigation_timeline",
    "endpoint_evidence",
}

EXPECTED_FIELDS = {
    "collection_timestamp",
    "collection_status",
    "collected_scopes",
    "failed_scopes",
    "telemetry_data",
    "collection_timestamps",
}

VALID_STATUSES = {
    "SUCCESS",
    "PARTIAL",
    "FAILED",
    "NO_AUTHORIZED_SCOPES",
}


def _validate_timestamp(value, field):
    if not isinstance(value, str):
        raise CollectionResultValidationError(
            f"Invalid timestamp: {field}"
        )

    try:
        parsed = datetime.fromisoformat(
            value.replace("Z", "+00:00")
        )
    except ValueError as exc:
        raise CollectionResultValidationError(
            f"Invalid timestamp: {field}"
        ) from exc

    if parsed.tzinfo is None:
        raise CollectionResultValidationError(
            f"Timezone missing: {field}"
        )


def validate_collection_result(result):

    if not isinstance(result, dict):
        raise CollectionResultValidationError(
            "Collection result must be a dictionary."
        )

    optional_fields = {"evidence_package"}
    actual_fields = set(result)

    if (
        not EXPECTED_FIELDS.issubset(actual_fields)
        or actual_fields - EXPECTED_FIELDS - optional_fields
    ):
        raise CollectionResultValidationError(
            "Invalid collection result fields."
        )

    if "evidence_package" in result:
        package = result["evidence_package"]

        if (
            not isinstance(package, dict)
            or set(package) != {"evidence_id"}
        ):
            raise CollectionResultValidationError(
                "Invalid evidence package reference."
            )

        evidence_id = package["evidence_id"]

        try:
            parsed_id = uuid.UUID(evidence_id)
        except (ValueError, TypeError, AttributeError) as exc:
            raise CollectionResultValidationError(
                "Invalid evidence package ID."
            ) from exc

        if str(parsed_id) != evidence_id:
            raise CollectionResultValidationError(
                "Non-canonical evidence package ID."
            )

    _validate_timestamp(
        result["collection_timestamp"],
        "collection_timestamp",
    )

    status = result["collection_status"]

    if status not in VALID_STATUSES:
        raise CollectionResultValidationError(
            "Invalid collection status."
        )

    collected = result["collected_scopes"]
    failed = result["failed_scopes"]
    telemetry = result["telemetry_data"]
    timestamps = result["collection_timestamps"]

    if not isinstance(collected, list):
        raise CollectionResultValidationError(
            "Invalid collected scopes."
        )

    if not isinstance(failed, list):
        raise CollectionResultValidationError(
            "Invalid failed scopes."
        )

    if not isinstance(telemetry, dict):
        raise CollectionResultValidationError(
            "Invalid telemetry data."
        )

    if not isinstance(timestamps, dict):
        raise CollectionResultValidationError(
            "Invalid collection timestamps."
        )

    if len(collected) != len(set(collected)):
        raise CollectionResultValidationError(
            "Duplicate collected scopes."
        )

    if not all(
        isinstance(scope, str) and scope in COLLECTABLE_SCOPES
        for scope in collected
    ):
        raise CollectionResultValidationError(
            "Unknown or restricted collected scope."
        )

    allowed_telemetry = set(collected)

    if "investigation_timeline" in telemetry:
        allowed_telemetry.add("investigation_timeline")

    if set(telemetry) != allowed_telemetry:
        raise CollectionResultValidationError(
            "Telemetry scope mismatch."
        )

    if set(timestamps) != allowed_telemetry:
        raise CollectionResultValidationError(
            "Timestamp scope mismatch."
        )

    for scope, timestamp in timestamps.items():
        _validate_timestamp(
            timestamp,
            f"collection_timestamps[{scope}]",
        )

    failed_scopes = []

    for record in failed:
        if not isinstance(record, dict):
            raise CollectionResultValidationError(
                "Invalid failed scope record."
            )

        if set(record) != {"scope", "error_type"}:
            raise CollectionResultValidationError(
                "Invalid failed scope fields."
            )

        scope = record["scope"]
        error_type = record["error_type"]

        if not isinstance(scope, str) or scope not in EXPECTED_SCOPES:
            raise CollectionResultValidationError(
                "Unknown failed scope."
            )

        if (
            scope in failed_scopes
            or scope in collected
            or (scope == "investigation_timeline" and scope in telemetry)
            or (scope == "endpoint_evidence" and "evidence_package" in result)
        ):
            raise CollectionResultValidationError(
                "Duplicate or conflicting scope."
            )

        if not isinstance(error_type, str) or not error_type:
            raise CollectionResultValidationError(
                "Invalid failure type."
            )

        failed_scopes.append(scope)

    if status == "SUCCESS" and (not collected or failed):
        raise CollectionResultValidationError("Invalid SUCCESS status.")

    if status == "PARTIAL" and (not collected or not failed):
        raise CollectionResultValidationError("Invalid PARTIAL status.")

    if status == "FAILED" and (collected or not failed):
        raise CollectionResultValidationError("Invalid FAILED status.")

    if status == "NO_AUTHORIZED_SCOPES" and (collected or failed):
        raise CollectionResultValidationError(
            "Invalid NO_AUTHORIZED_SCOPES status."
        )

    return True
