from __future__ import annotations

from boxrouter.adapters.base import AdapterError, ProviderAdapter
from boxrouter.adapters.cloud import DaytonaAdapter, E2BAdapter, ModalAdapter
from boxrouter.adapters.docker import DockerAdapter
from boxrouter.adapters.edge import EdgeDaemonAdapter
from boxrouter.adapters.local import LocalProcessAdapter
from boxrouter.adapters.remote import REMOTE_ADAPTERS
from boxrouter.models import ProviderSpec


def create_adapter(spec: ProviderSpec, allow_simulated_cloud: bool = False) -> ProviderAdapter:
    mapping = {
        "local": lambda s: LocalProcessAdapter(s),
        "docker": lambda s: DockerAdapter(s),
        "edge_daemon": lambda s: EdgeDaemonAdapter(s),
        "e2b": lambda s: E2BAdapter(s, allow_simulated=allow_simulated_cloud),
        "daytona": lambda s: DaytonaAdapter(s, allow_simulated=allow_simulated_cloud),
        "modal": lambda s: ModalAdapter(s, allow_simulated=allow_simulated_cloud),
    }
    for name, cls in REMOTE_ADAPTERS.items():
        mapping[name] = lambda s, cls=cls: cls(s, allow_simulated=allow_simulated_cloud)
    factory = mapping.get(spec.adapter)
    if not factory:
        raise AdapterError(f"Unknown adapter type '{spec.adapter}' for provider '{spec.id}'")
    return factory(spec)


__all__ = [
    "AdapterError",
    "ProviderAdapter",
    "LocalProcessAdapter",
    "DockerAdapter",
    "EdgeDaemonAdapter",
    "E2BAdapter",
    "DaytonaAdapter",
    "ModalAdapter",
    "create_adapter",
]
