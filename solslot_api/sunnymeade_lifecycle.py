"""Process-local host enrollment for Sunnymeade source and reserve review.

The operator supplies a trusted startup configuration separately to each
process. No HTTP input, saved launch receipt, or default enrolls a host.
Remaining unconfigured keeps new orders closed and permits status recovery.
"""

from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

from .sunnymeade_close import GENERATION


@dataclass(frozen=True)
class AdmissionConfig:
    writers: tuple[tuple[str, Path], ...]
    journal: Path
    evidence: Path
    verifier_hex: str
    binding: str
    roster_sha256: str


@contextmanager
def admitted(target, settings, config, *, role):
    if role not in ("coordinator", "validator"):
        raise ValueError("SOLS_HOST_UNAVAILABLE")
    attrs = ("sunnymeade_sources", "sunnymeade_reserve_admission")
    if any(hasattr(target, name) for name in attrs):
        raise ValueError("SOLS_HOST_ALREADY_SET")
    if config is None:
        yield
        return
    if (
        type(config) is not AdmissionConfig
        or settings.network != "mainnet"
        or settings.deployment_generation_id != GENERATION
        or settings.generation_sols_batch_enabled is not True
        or (role == "coordinator" and settings.mainnet_confirmed_admin_only is not True)
        or type(config.writers) is not tuple
        or len(config.writers) != len(dict(config.writers))
    ):
        raise ValueError("SOLS_HOST_UNAVAILABLE")
    from .sunnymeade_host import open_host

    host = open_host(
        writers=dict(config.writers),
        journal=config.journal,
        evidence=config.evidence,
        binding=config.binding,
        verifier_hex=config.verifier_hex,
        roster_sha256=config.roster_sha256,
    )
    # Publish sources last and revoke first. A validator needs no admission
    # endpoint. Its assignment reader rechecks the same evidence on every read.
    installed = []
    try:
        for name in reversed(attrs if role == "coordinator" else attrs[:1]):
            setattr(target, name, getattr(host, name))
            installed.append(name)
        yield
    finally:
        for name in reversed(installed):
            if hasattr(target, name):
                delattr(target, name)
