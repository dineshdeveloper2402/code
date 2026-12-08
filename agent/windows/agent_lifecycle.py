import os
import sys
import time
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]

if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from agent.windows.permissions import load_config, get_enabled_permissions
from agent.windows.telemetry_transport import TelemetryTransport
from agent.windows.collection_orchestrator import CollectionOrchestrator
from agent.windows.agent_execution import execute_once


class AgentLifecycle:
    STOPPED = "STOPPED"
    RUNNING = "RUNNING"

    def __init__(self):
        self.state = self.STOPPED
        self.enabled_permissions = frozenset()

    def start(self, owner_approved=False):
        if self.state == self.RUNNING:
            return False

        config = load_config()
        enabled_permissions = get_enabled_permissions(config)

        if config["execution_mode"] != "foreground":
            return False

        if config["automatic_start"] is not False:
            return False

        if config["owner_approval_required"] is not True:
            return False

        if owner_approved is not True:
            return False

        self.enabled_permissions = enabled_permissions
        self.state = self.RUNNING
        return True

    def stop(self):
        if self.state == self.STOPPED:
            return False

        self.enabled_permissions = frozenset()
        self.state = self.STOPPED
        return True

    def run_foreground(self):
        print("UNKNOWN-X Windows Agent")
        print("Execution mode: FOREGROUND")
        print("Automatic startup: DISABLED")

        approval = input(
            "Authorize one telemetry collection and transmission? [y/N]: "
        ).strip().lower()

        if approval != "y":
            print("OWNER_APPROVAL_NOT_GRANTED")
            return False

        if os.name != "nt":
            print("ERROR: Windows execution is required.")
            return False

        receiver_url = os.environ.get("UNKNOWNX_RECEIVER_URL", "").strip()
        thumbprint = os.environ.get(
            "UNKNOWNX_CLIENT_CERT_THUMBPRINT", ""
        ).strip()

        if not receiver_url:
            print("ERROR: UNKNOWNX_RECEIVER_URL is not configured.")
            return False

        if len(thumbprint) != 40 or any(
            char not in "0123456789abcdefABCDEF"
            for char in thumbprint
        ):
            print("ERROR: A valid Windows client certificate thumbprint is required.")
            return False

        try:
            transport = TelemetryTransport(
                receiver_url=receiver_url,
                ca_certificate=None,
                client_certificate=None,
                client_private_key=None,
                windows_certificate_thumbprint=thumbprint,
            )

            orchestrator = CollectionOrchestrator(self)

            result = execute_once(
                lifecycle=self,
                orchestrator=orchestrator,
                transport=transport,
                owner_approved=True,
            )

            print("AGENT_EXECUTION_SUCCESS")
            print("COLLECTED_SCOPES=" + ",".join(
                result.get("collected_scopes", [])
            ))
            print("TELEMETRY_TRANSMISSION_COMPLETED")
            return True

        except KeyboardInterrupt:
            print("EXECUTION_INTERRUPTED_BY_OWNER")
            return False

        except Exception as exc:
            print("AGENT_EXECUTION_FAILED: " + str(exc))
            return False


if __name__ == "__main__":
    AgentLifecycle().run_foreground()
