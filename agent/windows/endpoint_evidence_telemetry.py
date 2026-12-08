from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import tempfile
import time
import uuid


PROJECT_DIR = Path(__file__).resolve().parents[2]
EVIDENCE_DIR = PROJECT_DIR / "evidence"
REGISTRY = EVIDENCE_DIR / "registry.json"


class EvidenceAuthorizationError(Exception):
    """Raised when endpoint evidence generation is not authorized."""


class EvidenceDataError(Exception):
    """Raised when supplied evidence data is invalid."""


SCOPE_FIELDS = {
    "system_information": "system",
    "process_information": "processes",
    "network_information": "network",
    "windows_event_logs": "event_logs",
    "usb_device_metadata": "usb_devices",
    "persistence_metadata": "persistence",
    "security_configuration": "security",
    "investigation_timeline": "timeline",
}

FIELDS = {
    "system_information": {
        "operating_system": {
            "name", "version", "build", "architecture"
        },
        "computer": {"hostname"},
        "memory": {
            "total_bytes", "free_bytes", "used_bytes", "usage_percent"
        },
        "processors": {
            "Name", "NumberOfCores",
            "NumberOfLogicalProcessors", "MaxClockSpeed"
        },
        "disks": {"DeviceID", "FileSystem", "Size", "FreeSpace"},
    },
    "process_information": {
        "Name", "ProcessId", "ParentProcessId",
        "ExecutablePath", "WorkingSetSize"
    },
    "network_information": {
        "adapter": {
            "name", "description", "status", "mac_address",
            "interface_index", "ip_addresses", "gateways", "dns_servers"
        },
        "ip": {"IPAddress", "AddressFamily", "PrefixLength"},
        "connection": {
            "LocalAddress", "LocalPort", "RemoteAddress",
            "RemotePort", "State"
        },
    },
    "windows_event_logs": {
        "log_name", "event_id", "event_level",
        "source", "timestamp", "record_id"
    },
    "usb_device_metadata": {
        "registry_category", "device_class", "instance_id",
        "friendly_name", "manufacturer", "description", "service"
    },
    "persistence_metadata": {
        "category", "location", "name", "status"
    },
    "security_configuration": {
        "defender": {
            "service_enabled", "antivirus_enabled",
            "realtime_protection_enabled",
            "behavior_monitor_enabled", "ioav_protection_enabled",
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
    },
}

TIMELINE_CATEGORIES = {
    "system_information": {"SYSTEM_SNAPSHOT"},
    "process_information": {"PROCESS_SNAPSHOT"},
    "network_information": {"NETWORK_ADAPTER", "NETWORK_CONNECTION"},
    "windows_event_logs": {"WINDOWS_EVENT"},
    "usb_device_metadata": {"USB_DEVICE"},
    "persistence_metadata": {"PERSISTENCE_ENTRY"},
    "security_configuration": {"SECURITY_SNAPSHOT"},
}


def _require_dict(value, label):
    if not isinstance(value, dict):
        raise EvidenceDataError(f"Invalid data structure: {label}")
    return value


def _require_list(value, label):
    if not isinstance(value, list):
        raise EvidenceDataError(f"Invalid collection: {label}")
    return value


def _filter_fields(record, allowed, label):
    record = _require_dict(record, label)
    return {key: value for key, value in record.items() if key in allowed}


def _sanitize_system(data):
    data = _require_dict(data, "system_information")
    result = {}

    for section in ("operating_system", "computer", "memory"):
        value = _require_dict(data.get(section), section)
        result[section] = _filter_fields(
            value, FIELDS["system_information"][section], section
        )

    for section in ("processors", "disks"):
        records = _require_list(data.get(section), section)
        result[section] = [
            _filter_fields(
                item, FIELDS["system_information"][section], section
            )
            for item in records
        ]

    return result


def _sanitize_processes(data):
    data = _require_dict(data, "process_information")
    records = _require_list(data.get("processes"), "processes")

    if data.get("total_processes") != len(records):
        raise EvidenceDataError("Process count mismatch.")

    return {
        "total_processes": len(records),
        "processes": [
            _filter_fields(
                item, FIELDS["process_information"], "process"
            )
            for item in records
        ],
    }


def _sanitize_network(data):
    data = _require_dict(data, "network_information")
    adapters = _require_list(data.get("adapters"), "adapters")
    connections = _require_list(data.get("connections"), "connections")

    if data.get("total_adapters") != len(adapters):
        raise EvidenceDataError("Adapter count mismatch.")

    if data.get("total_connections") != len(connections):
        raise EvidenceDataError("Connection count mismatch.")

    sanitized_adapters = []

    for item in adapters:
        adapter = _filter_fields(
            item, FIELDS["network_information"]["adapter"], "adapter"
        )

        if "ip_addresses" in adapter:
            addresses = _require_list(
                adapter["ip_addresses"], "adapter IP addresses"
            )
            adapter["ip_addresses"] = [
                _filter_fields(
                    address, FIELDS["network_information"]["ip"], "IP address"
                )
                for address in addresses
            ]

        for field in ("gateways", "dns_servers"):
            if field in adapter:
                _require_list(adapter[field], field)

        sanitized_adapters.append(adapter)

    sanitized_connections = [
        _filter_fields(
            item, FIELDS["network_information"]["connection"],
            "network connection"
        )
        for item in connections
    ]

    return {
        "total_adapters": len(sanitized_adapters),
        "adapters": sanitized_adapters,
        "total_connections": len(sanitized_connections),
        "connections": sanitized_connections,
    }


def _sanitize_event_logs(data):
    data = _require_dict(data, "windows_event_logs")
    events = _require_list(data.get("events"), "events")

    if data.get("total_events") != len(events):
        raise EvidenceDataError("Event count mismatch.")

    return {
        "total_events": len(events),
        "events": [
            _filter_fields(
                event, FIELDS["windows_event_logs"], "event"
            )
            for event in events
        ],
    }


def _sanitize_usb(data):
    data = _require_dict(data, "usb_device_metadata")
    devices = _require_list(data.get("devices"), "devices")

    if data.get("total_devices") != len(devices):
        raise EvidenceDataError("USB device count mismatch.")

    return {
        "total_devices": len(devices),
        "devices": [
            _filter_fields(
                device, FIELDS["usb_device_metadata"], "USB device"
            )
            for device in devices
        ],
    }


def _sanitize_persistence(data):
    data = _require_dict(data, "persistence_metadata")
    entries = _require_list(data.get("entries"), "entries")

    if data.get("total_entries") != len(entries):
        raise EvidenceDataError("Persistence entry count mismatch.")

    return {
        "total_entries": len(entries),
        "entries": [
            _filter_fields(
                entry, FIELDS["persistence_metadata"], "persistence entry"
            )
            for entry in entries
        ],
    }


def _sanitize_security(data):
    data = _require_dict(data, "security_configuration")
    result = {}

    for section in ("defender", "uac_configuration"):
        value = data.get(section)
        if value is not None:
            result[section] = _filter_fields(
                value, FIELDS["security_configuration"][section], section
            )

    for section in ("firewall_profiles", "antivirus_products"):
        records = _require_list(data.get(section), section)
        result[section] = [
            _filter_fields(
                item, FIELDS["security_configuration"][section], section
            )
            for item in records
        ]

    if "secure_boot_enabled" in data:
        value = data["secure_boot_enabled"]
        if value is not None and not isinstance(value, bool):
            raise EvidenceDataError("Invalid Secure Boot status.")
        result["secure_boot_enabled"] = value

    return result


def _sanitize_timeline(data, permissions):
    data = _require_dict(data, "investigation_timeline")
    records = _require_list(data.get("timeline"), "timeline")

    if data.get("total_events") != len(records):
        raise EvidenceDataError("Timeline count mismatch.")

    sanitized = []

    for item in records:
        item = _require_dict(item, "timeline item")
        source = item.get("source_scope")
        category = item.get("category")

        if source not in TIMELINE_CATEGORIES:
            raise EvidenceDataError("Invalid timeline source scope.")

        if source not in permissions:
            raise EvidenceAuthorizationError(
                f"Timeline source permission is not enabled: {source}"
            )

        if category not in TIMELINE_CATEGORIES[source]:
            raise EvidenceDataError("Invalid timeline category.")

        timestamp = item.get("timestamp_utc")
        timestamp_type = item.get("timestamp_type")

        if not isinstance(timestamp, str) or not timestamp.strip():
            raise EvidenceDataError("Invalid timeline timestamp.")

        try:
            parsed_timestamp = datetime.fromisoformat(
                timestamp.replace("Z", "+00:00")
            )
        except ValueError as exc:
            raise EvidenceDataError(
                "Invalid timeline timestamp."
            ) from exc

        if parsed_timestamp.tzinfo is None:
            raise EvidenceDataError(
                "Timeline timestamp timezone is required."
            )

        if timestamp_type not in {"EVENT", "COLLECTION"}:
            raise EvidenceDataError("Invalid timeline timestamp type.")

        if (
            timestamp_type == "EVENT"
            and source != "windows_event_logs"
        ):
            raise EvidenceDataError(
                "EVENT timestamp requires windows_event_logs source."
            )

        record = _require_dict(item.get("record"), "timeline record")

        if source == "system_information":
            record = _sanitize_system(record)
        elif source == "process_information":
            record = _filter_fields(
                record, FIELDS["process_information"], "timeline process"
            )
        elif source == "network_information":
            allowed = (
                FIELDS["network_information"]["adapter"]
                if category == "NETWORK_ADAPTER"
                else FIELDS["network_information"]["connection"]
            )
            record = _filter_fields(record, allowed, "timeline network")

            if "ip_addresses" in record:
                record["ip_addresses"] = [
                    _filter_fields(
                        address, FIELDS["network_information"]["ip"],
                        "timeline IP"
                    )
                    for address in _require_list(
                        record["ip_addresses"], "timeline IP addresses"
                    )
                ]
        elif source == "windows_event_logs":
            record = _filter_fields(
                record, FIELDS["windows_event_logs"], "timeline event"
            )
        elif source == "usb_device_metadata":
            record = _filter_fields(
                record, FIELDS["usb_device_metadata"], "timeline USB"
            )
        elif source == "persistence_metadata":
            record = _filter_fields(
                record, FIELDS["persistence_metadata"], "timeline persistence"
            )
        elif source == "security_configuration":
            record = _sanitize_security(record)

        sanitized.append({
            "timestamp_utc": timestamp,
            "timestamp_type": timestamp_type,
            "source_scope": source,
            "category": category,
            "record": record,
        })

    return {"total_events": len(sanitized), "timeline": sanitized}


SANITIZERS = {
    "system_information": _sanitize_system,
    "process_information": _sanitize_processes,
    "network_information": _sanitize_network,
    "windows_event_logs": _sanitize_event_logs,
    "usb_device_metadata": _sanitize_usb,
    "persistence_metadata": _sanitize_persistence,
    "security_configuration": _sanitize_security,
}


class EndpointEvidenceTelemetry:

    def __init__(self, lifecycle):
        self.lifecycle = lifecycle

    def _check_authorization(self):
        if self.lifecycle.state != self.lifecycle.RUNNING:
            raise EvidenceAuthorizationError("Agent must be RUNNING.")

        if "endpoint_evidence" not in self.lifecycle.enabled_permissions:
            raise EvidenceAuthorizationError(
                "Endpoint evidence permission is not enabled."
            )

    def build_package(self, telemetry_data):
        self._check_authorization()

        if not isinstance(telemetry_data, dict):
            raise EvidenceDataError(
                "Telemetry data must be a dictionary."
            )

        unknown_scopes = set(telemetry_data) - set(SCOPE_FIELDS)
        if unknown_scopes:
            raise EvidenceDataError(
                f"Unsupported telemetry scopes: {sorted(unknown_scopes)}"
            )

        permissions = self.lifecycle.enabled_permissions
        endpoint_information = {}

        for scope, data in telemetry_data.items():
            if scope not in permissions:
                raise EvidenceAuthorizationError(
                    f"Source permission is not enabled: {scope}"
                )

            if scope == "investigation_timeline":
                sanitized = _sanitize_timeline(data, permissions)
            else:
                sanitized = SANITIZERS[scope](data)

            endpoint_information[SCOPE_FIELDS[scope]] = sanitized

        if not endpoint_information:
            raise EvidenceDataError(
                "No authorized telemetry data supplied."
            )

        return {
            "evidence_id": str(uuid.uuid4()),
            "collection_timestamp": datetime.now(
                timezone.utc
            ).isoformat(),
            "collection_status": "SUCCESS",
            "collection_type": "AUTHORIZED_ENDPOINT_TELEMETRY",
            "endpoint_information": endpoint_information,
            "limitations": [
                "Only explicitly authorized telemetry scopes included."
            ],
        }

    def save_package(self, package, owner_authorized=False):
        """Save an explicitly approved endpoint evidence package."""

        self._check_authorization()

        if owner_authorized is not True:
            raise EvidenceAuthorizationError(
                "Explicit owner authorization is required."
            )

        if not isinstance(package, dict):
            raise EvidenceDataError("Evidence package must be a dictionary.")

        evidence_id = package.get("evidence_id")

        try:
            parsed_id = uuid.UUID(evidence_id)
        except (ValueError, TypeError, AttributeError) as exc:
            raise EvidenceDataError("Invalid evidence ID.") from exc

        if str(parsed_id) != evidence_id:
            raise EvidenceDataError("Evidence ID must be a canonical UUID.")

        expected_package_fields = {
            "evidence_id",
            "collection_timestamp",
            "collection_status",
            "collection_type",
            "endpoint_information",
            "limitations",
        }

        if set(package) != expected_package_fields:
            raise EvidenceDataError(
                "Invalid endpoint evidence package fields."
            )

        endpoint_information = package.get("endpoint_information")

        if (
            package.get("collection_status") != "SUCCESS"
            or package.get("collection_type")
            != "AUTHORIZED_ENDPOINT_TELEMETRY"
            or not isinstance(endpoint_information, dict)
            or not isinstance(package.get("limitations"), list)
            or package["limitations"] != [
                "Only explicitly authorized telemetry scopes included."
            ]
        ):
            raise EvidenceDataError("Invalid endpoint evidence package.")

        field_scopes = {
            field: scope for scope, field in SCOPE_FIELDS.items()
        }
        permissions = self.lifecycle.enabled_permissions

        if not endpoint_information:
            raise EvidenceDataError(
                "No authorized telemetry data supplied."
            )

        for field, data in endpoint_information.items():
            scope = field_scopes.get(field)

            if scope is None:
                raise EvidenceDataError(
                    "Unsupported endpoint evidence field."
                )

            if scope not in permissions:
                raise EvidenceAuthorizationError(
                    f"Source permission is not enabled: {scope}"
                )

            if scope == "investigation_timeline":
                sanitized = _sanitize_timeline(data, permissions)
            else:
                sanitized = SANITIZERS[scope](data)

            if sanitized != data:
                raise EvidenceDataError(
                    f"Endpoint evidence data failed sanitization: {scope}"
                )

        timestamp = package.get("collection_timestamp")
        try:
            parsed_timestamp = datetime.fromisoformat(
                timestamp.replace("Z", "+00:00")
            )
        except (ValueError, TypeError, AttributeError) as exc:
            raise EvidenceDataError(
                "Invalid collection timestamp."
            ) from exc

        if parsed_timestamp.tzinfo is None:
            raise EvidenceDataError(
                "Collection timestamp timezone is required."
            )

        if EVIDENCE_DIR.is_symlink() or not EVIDENCE_DIR.is_dir():
            raise EvidenceDataError("Evidence directory is unavailable.")

        if REGISTRY.is_symlink():
            raise EvidenceDataError("Registry symlinks are not permitted.")

        stored_filename = (
            f"{evidence_id}__endpoint_telemetry.json"
        )
        evidence_path = EVIDENCE_DIR / stored_filename
        lock_path = EVIDENCE_DIR / "registry.json.lock"

        package_bytes = json.dumps(
            package,
            indent=4,
            ensure_ascii=False,
            sort_keys=True,
        ).encode("utf-8")

        digest = hashlib.sha256(package_bytes).hexdigest()
        lock_fd = None
        lock_owned = False
        package_created = False
        registry_committed = False
        registry_temp_path = None

        try:
            deadline = time.monotonic() + 5.0

            while lock_fd is None:
                try:
                    lock_fd = os.open(
                        lock_path,
                        os.O_CREAT | os.O_EXCL | os.O_WRONLY,
                        0o600,
                    )
                    lock_owned = True
                except FileExistsError:
                    if time.monotonic() >= deadline:
                        raise EvidenceDataError(
                            "Registry is locked by another operation."
                        )
                    time.sleep(0.1)

            os.write(lock_fd, str(os.getpid()).encode("ascii"))
            os.fsync(lock_fd)
            os.close(lock_fd)
            lock_fd = None

            self._check_authorization()

            if REGISTRY.is_symlink():
                raise EvidenceDataError(
                    "Registry symlinks are not permitted."
                )

            if not REGISTRY.is_file():
                raise EvidenceDataError("Evidence registry is missing.")

            try:
                with REGISTRY.open("r", encoding="utf-8") as registry_file:
                    registry = json.load(registry_file)
            except (OSError, ValueError, UnicodeError) as exc:
                raise EvidenceDataError(
                    "Evidence registry is unreadable or invalid."
                ) from exc

            if (
                not isinstance(registry, dict)
                or not isinstance(registry.get("evidence"), list)
            ):
                raise EvidenceDataError(
                    "Evidence registry structure is invalid."
                )

            records = registry["evidence"]

            for record in records:
                if not isinstance(record, dict):
                    raise EvidenceDataError(
                        "Evidence registry contains an invalid record."
                    )
                if record.get("evidence_id") == evidence_id:
                    raise EvidenceDataError(
                        "Evidence ID already exists in the registry."
                    )
                if record.get("stored_filename") == stored_filename:
                    raise EvidenceDataError(
                        "Evidence filename already exists in the registry."
                    )

            if evidence_path.exists() or evidence_path.is_symlink():
                raise EvidenceDataError(
                    "Evidence file already exists; overwrite is forbidden."
                )

            file_fd = os.open(
                evidence_path,
                os.O_CREAT | os.O_EXCL | os.O_WRONLY,
                0o600,
            )
            package_created = True

            with os.fdopen(file_fd, "wb") as evidence_file:
                evidence_file.write(package_bytes)
                evidence_file.flush()
                os.fsync(evidence_file.fileno())

            now = datetime.now(timezone.utc).isoformat()

            new_record = {
                "evidence_id": evidence_id,
                "original_filename": "endpoint_telemetry.json",
                "stored_filename": stored_filename,
                "file_extension": ".json",
                "file_size_bytes": len(package_bytes),
                "sha256": digest,
                "collection_timestamp": timestamp,
                "collection_status": "SUCCESS",
                "custody_history": [
                    {
                        "event": "EVIDENCE_COLLECTED",
                        "timestamp": now,
                        "details": (
                            "Owner-authorized endpoint telemetry package "
                            "saved and SHA-256 calculated."
                        ),
                    }
                ],
            }

            updated_registry = dict(registry)
            updated_registry["evidence"] = records + [new_record]

            registry_bytes = json.dumps(
                updated_registry,
                indent=4,
                ensure_ascii=False,
                sort_keys=True,
            ).encode("utf-8")

            temp_fd, temp_name = tempfile.mkstemp(
                prefix=".registry-",
                suffix=".tmp",
                dir=EVIDENCE_DIR,
            )
            registry_temp_path = Path(temp_name)

            with os.fdopen(temp_fd, "wb") as registry_file:
                registry_file.write(registry_bytes)
                registry_file.flush()
                os.fsync(registry_file.fileno())

            self._check_authorization()
            os.replace(registry_temp_path, REGISTRY)
            registry_temp_path = None
            registry_committed = True

            return {
                "evidence_id": evidence_id,
                "stored_filename": stored_filename,
                "sha256": digest,
                "file_size_bytes": len(package_bytes),
                "registry_status": "UPDATED",
            }

        except Exception:
            if package_created and not registry_committed:
                try:
                    evidence_path.unlink()
                except OSError:
                    pass
            raise

        finally:
            if lock_fd is not None:
                os.close(lock_fd)

            if registry_temp_path is not None:
                try:
                    registry_temp_path.unlink()
                except OSError:
                    pass

            if lock_owned:
                try:
                    lock_path.unlink()
                except OSError:
                    pass
