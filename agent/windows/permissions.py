import json
from pathlib import Path


CONFIG_PATH = Path(__file__).resolve().parent / "agent_config.json"

EXPECTED_CONFIG_KEYS = {
    "agent_name",
    "agent_version",
    "execution_mode",
    "automatic_start",
    "owner_approval_required",
    "telemetry_permissions",
}

EXPECTED_SCOPES = {
    "system_information",
    "process_information",
    "network_information",
    "windows_event_logs",
    "usb_device_metadata",
    "persistence_metadata",
    "security_configuration",
    "investigation_timeline",
    "endpoint_evidence",
}


class PermissionConfigurationError(Exception):
    """Raised when agent permission configuration is invalid."""


def load_config(config_path=CONFIG_PATH):
    try:
        with Path(config_path).open("r", encoding="utf-8") as file:
            config = json.load(file)
    except (OSError, json.JSONDecodeError) as exc:
        raise PermissionConfigurationError(
            f"Unable to load agent configuration: {exc}"
        ) from exc

    if not isinstance(config, dict):
        raise PermissionConfigurationError("Configuration must be a JSON object.")

    if set(config) != EXPECTED_CONFIG_KEYS:
        raise PermissionConfigurationError(
            "Configuration contains missing or unknown top-level keys."
        )

    if not isinstance(config["agent_name"], str) or not config["agent_name"]:
        raise PermissionConfigurationError("Invalid agent_name.")

    if not isinstance(config["agent_version"], str) or not config["agent_version"]:
        raise PermissionConfigurationError("Invalid agent_version.")

    if config["execution_mode"] != "foreground":
        raise PermissionConfigurationError("Only foreground execution is permitted.")

    if config["automatic_start"] is not False:
        raise PermissionConfigurationError("Automatic start must remain disabled.")

    if config["owner_approval_required"] is not True:
        raise PermissionConfigurationError("Owner approval must remain required.")

    permissions = config["telemetry_permissions"]

    if not isinstance(permissions, dict):
        raise PermissionConfigurationError("telemetry_permissions must be an object.")

    if set(permissions) != EXPECTED_SCOPES:
        raise PermissionConfigurationError(
            "Permission scopes contain missing or unknown entries."
        )

    if any(type(value) is not bool for value in permissions.values()):
        raise PermissionConfigurationError(
            "Every permission value must be a Boolean."
        )

    return config


def get_enabled_permissions(config):
    permissions = config.get("telemetry_permissions")

    if not isinstance(permissions, dict):
        raise PermissionConfigurationError("Invalid permission data.")

    if set(permissions) != EXPECTED_SCOPES:
        raise PermissionConfigurationError("Unknown or missing permission scopes.")

    if any(type(value) is not bool for value in permissions.values()):
        raise PermissionConfigurationError("Permission values must be Boolean.")

    return frozenset(
        scope for scope, enabled in permissions.items() if enabled is True
    )


def is_permission_enabled(config, scope):
    if scope not in EXPECTED_SCOPES:
        raise PermissionConfigurationError(f"Unknown permission scope: {scope}")

    return scope in get_enabled_permissions(config)


if __name__ == "__main__":
    configuration = load_config()
    enabled = get_enabled_permissions(configuration)

    print("Configuration: VALID")
    print(f"Execution mode: {configuration['execution_mode']}")
    print(f"Owner approval required: {configuration['owner_approval_required']}")
    print(f"Enabled permissions: {len(enabled)}")
    print("Telemetry collection: NOT STARTED")
