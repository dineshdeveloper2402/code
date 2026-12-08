from datetime import datetime


class TimelineAuthorizationError(Exception):
    """Raised when timeline generation is not authorized."""


class TimelineDataError(Exception):
    """Raised when supplied telemetry data is invalid."""


SOURCE_SCOPES = {
    "system_information",
    "process_information",
    "network_information",
    "windows_event_logs",
    "usb_device_metadata",
    "persistence_metadata",
    "security_configuration",
}


class InvestigationTimelineTelemetry:

    ALLOWED_SECURITY_WARNINGS = frozenset({
        "DEFENDER_STATUS_UNAVAILABLE",
        "FIREWALL_INFORMATION_UNAVAILABLE",
        "ANTIVIRUS_PRODUCT_INFORMATION_UNAVAILABLE",
        "UAC_CONFIGURATION_UNAVAILABLE",
        "SECURE_BOOT_STATUS_UNAVAILABLE",
    })

    def __init__(self, lifecycle):
        self.lifecycle = lifecycle

    @staticmethod
    def _validate_timestamp(value, field_name):
        if not isinstance(value, str) or not value.strip():
            raise TimelineDataError(
                f"Missing or invalid timestamp: {field_name}"
            )

        try:
            parsed = datetime.fromisoformat(
                value.replace("Z", "+00:00")
            )
        except ValueError as exc:
            raise TimelineDataError(
                f"Invalid timestamp: {field_name}"
            ) from exc

        if parsed.tzinfo is None:
            raise TimelineDataError(
                f"Timezone information required: {field_name}"
            )

        return parsed

    def _check_authorization(self):

        if self.lifecycle.state != self.lifecycle.RUNNING:
            raise TimelineAuthorizationError(
                "Agent must be RUNNING."
            )

        permissions = self.lifecycle.enabled_permissions

        if "investigation_timeline" not in permissions:
            raise TimelineAuthorizationError(
                "Timeline permission is not enabled."
            )

    @staticmethod
    def _filter_fields(record, allowed_fields, field_name):
        if not isinstance(record, dict):
            raise TimelineDataError(
                f"Invalid record: {field_name}"
            )

        return {
            key: value
            for key, value in record.items()
            if key in allowed_fields
        }

    @staticmethod
    def _extract_records(scope, data):

        if not isinstance(data, dict):
            raise TimelineDataError(
                f"Invalid telemetry response: {scope}"
            )

        if scope == "system_information":
            allowed = {
                "operating_system": {
                    "name", "version", "build", "architecture"
                },
                "computer": {"hostname"},
                "memory": {
                    "total_bytes", "free_bytes",
                    "used_bytes", "usage_percent"
                },
            }

            record = {}
            for key, fields in allowed.items():
                value = data.get(key)

                if key in {"operating_system", "computer", "memory"}:
                    if not isinstance(value, dict):
                        raise TimelineDataError(
                            f"Invalid system section: {key}"
                        )
                    record[key] = InvestigationTimelineTelemetry._filter_fields(
                        value, fields, key
                    )

            for key, fields in (
                ("processors", {
                    "Name", "NumberOfCores",
                    "NumberOfLogicalProcessors", "MaxClockSpeed"
                }),
                ("disks", {
                    "DeviceID", "FileSystem", "Size", "FreeSpace"
                }),
            ):
                values = data.get(key)
                if not isinstance(values, list):
                    raise TimelineDataError(
                        f"Invalid system collection: {key}"
                    )
                record[key] = [
                    InvestigationTimelineTelemetry._filter_fields(
                        item, fields, key
                    )
                    for item in values
                ]

            return [("SYSTEM_SNAPSHOT", record)]

        if scope == "process_information":
            records = data.get("processes")
            if not isinstance(records, list):
                raise TimelineDataError("Invalid process collection.")

            allowed = {
                "Name", "ProcessId", "ParentProcessId",
                "ExecutablePath", "WorkingSetSize"
            }

            return [
                ("PROCESS_SNAPSHOT",
                 InvestigationTimelineTelemetry._filter_fields(
                     item, allowed, "process"
                 ))
                for item in records
            ]

        if scope == "network_information":
            adapters = data.get("adapters")
            connections = data.get("connections")

            if not isinstance(adapters, list):
                raise TimelineDataError("Invalid adapter collection.")

            if not isinstance(connections, list):
                raise TimelineDataError("Invalid connection collection.")

            adapter_fields = {
                "name", "description", "status", "mac_address",
                "interface_index", "gateways", "dns_servers"
            }
            ip_fields = {
                "IPAddress", "AddressFamily", "PrefixLength"
            }
            connection_fields = {
                "LocalAddress", "LocalPort", "RemoteAddress",
                "RemotePort", "State"
            }

            sanitized_adapters = []

            for item in adapters:
                adapter = (
                    InvestigationTimelineTelemetry._filter_fields(
                        item, adapter_fields | {"ip_addresses"},
                        "network adapter"
                    )
                )

                if "ip_addresses" in adapter:
                    addresses = adapter["ip_addresses"]
                    if not isinstance(addresses, list):
                        raise TimelineDataError(
                            "Invalid adapter IP collection."
                        )
                    adapter["ip_addresses"] = [
                        InvestigationTimelineTelemetry._filter_fields(
                            address, ip_fields, "adapter IP"
                        )
                        for address in addresses
                    ]

                for field in ("gateways", "dns_servers"):
                    if field in adapter and not isinstance(
                        adapter[field], list
                    ):
                        raise TimelineDataError(
                            f"Invalid network field: {field}"
                        )

                sanitized_adapters.append(adapter)

            sanitized_connections = [
                InvestigationTimelineTelemetry._filter_fields(
                    item, connection_fields, "network connection"
                )
                for item in connections
            ]

            return (
                [("NETWORK_ADAPTER", item)
                 for item in sanitized_adapters]
                + [("NETWORK_CONNECTION", item)
                   for item in sanitized_connections]
            )

        if scope == "windows_event_logs":
            records = data.get("events")
            if not isinstance(records, list):
                raise TimelineDataError("Invalid event collection.")

            allowed_fields = {
                "log_name", "event_id", "event_level",
                "source", "timestamp", "record_id"
            }

            return [
                ("WINDOWS_EVENT",
                 InvestigationTimelineTelemetry._filter_fields(
                     item, allowed_fields, "Windows Event Log"
                 ))
                for item in records
            ]

        if scope == "usb_device_metadata":
            records = data.get("devices")
            if not isinstance(records, list):
                raise TimelineDataError("Invalid USB collection.")

            allowed = {
                "registry_category", "device_class", "instance_id",
                "friendly_name", "manufacturer", "description", "service"
            }

            return [
                ("USB_DEVICE",
                 InvestigationTimelineTelemetry._filter_fields(
                     item, allowed, "USB device"
                 ))
                for item in records
            ]

        if scope == "persistence_metadata":
            records = data.get("entries")
            if not isinstance(records, list):
                raise TimelineDataError("Invalid persistence collection.")

            allowed = {"category", "location", "name", "status"}

            return [
                ("PERSISTENCE_ENTRY",
                 InvestigationTimelineTelemetry._filter_fields(
                     item, allowed, "persistence entry"
                 ))
                for item in records
            ]

        if scope == "security_configuration":
            allowed_sections = {
                "defender": {
                    "service_enabled", "antivirus_enabled",
                    "realtime_protection_enabled",
                    "behavior_monitor_enabled",
                    "ioav_protection_enabled",
                    "signature_last_updated"
                },
                "firewall_profiles": {
                    "name", "enabled", "default_inbound_action",
                    "default_outbound_action"
                },
                "antivirus_products": {"name", "product_state"},
                "uac_configuration": {
                    "enable_lua", "consent_prompt_behavior_admin",
                    "prompt_on_secure_desktop"
                },
            }

            record = {}

            for section, fields in allowed_sections.items():
                value = data.get(section)

                if section in {"firewall_profiles", "antivirus_products"}:
                    if not isinstance(value, list):
                        raise TimelineDataError(
                            f"Invalid security collection: {section}"
                        )
                    record[section] = [
                        InvestigationTimelineTelemetry._filter_fields(
                            item, fields, section
                        )
                        for item in value
                    ]
                elif value is not None:
                    record[section] = (
                        InvestigationTimelineTelemetry._filter_fields(
                            value, fields, section
                        )
                    )

            if "secure_boot_enabled" in data:
                record["secure_boot_enabled"] = data["secure_boot_enabled"]

            warnings = data.get("warnings", [])
            if not isinstance(warnings, list) or not all(
                isinstance(item, str)
                and item in InvestigationTimelineTelemetry.ALLOWED_SECURITY_WARNINGS
                for item in warnings
            ):
                raise TimelineDataError("Invalid security warnings.")

            record["warnings"] = list(warnings)

            return [("SECURITY_SNAPSHOT", record)]

        raise TimelineDataError(f"Unsupported source scope: {scope}")

    def build(self, telemetry_data, collection_timestamps):

        self._check_authorization()

        if not isinstance(telemetry_data, dict):
            raise TimelineDataError(
                "Telemetry data must be a dictionary."
            )

        if not isinstance(collection_timestamps, dict):
            raise TimelineDataError(
                "Collection timestamps must be a dictionary."
            )

        unknown_scopes = set(telemetry_data) - SOURCE_SCOPES

        if unknown_scopes:
            raise TimelineDataError(
                f"Unsupported telemetry scopes: {sorted(unknown_scopes)}"
            )

        permissions = self.lifecycle.enabled_permissions
        timeline = []

        for scope, data in telemetry_data.items():

            if scope not in permissions:
                raise TimelineAuthorizationError(
                    f"Source permission is not enabled: {scope}"
                )

            collection_time = collection_timestamps.get(scope)

            self._validate_timestamp(
                collection_time,
                f"collection_timestamps[{scope}]"
            )

            records = self._extract_records(scope, data)

            for category, record in records:

                if not isinstance(record, dict):
                    raise TimelineDataError(
                        f"Invalid record in source: {scope}"
                    )

                event_time = None
                timestamp_type = "COLLECTION"

                if scope == "windows_event_logs":
                    event_time = record.get("timestamp")

                    if event_time:
                        self._validate_timestamp(
                            event_time,
                            "event timestamp"
                        )
                        timestamp_type = "EVENT"

                timestamp = event_time or collection_time

                timeline.append({
                    "timestamp_utc": timestamp,
                    "timestamp_type": timestamp_type,
                    "source_scope": scope,
                    "category": category,
                    "record": record,
                })

        timeline.sort(
            key=lambda item: self._validate_timestamp(
                item["timestamp_utc"],
                "timeline timestamp"
            )
        )

        return {
            "total_events": len(timeline),
            "timeline": timeline,
        }
