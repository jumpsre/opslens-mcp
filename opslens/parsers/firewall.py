"""Pair systemctl states in catalog argument order."""

from . import ParseError

UNITS = ("firewalld", "ufw", "nftables", "iptables", "ip6tables")


def _states(text: str) -> list[str]:
    states = [line.strip() for line in text.splitlines()]
    if len(states) != len(UNITS) or any(len(state.split()) != 1 or "\0" in state for state in states):
        raise ParseError("Expected one state per firewall unit")
    return states


def parse_states(active_text: str, enabled_text: str | None) -> dict:
    active = _states(active_text)
    enabled = _states(enabled_text) if enabled_text is not None else [None] * len(UNITS)
    services = [
        {"name": name, "active": state, "enabled": startup}
        for name, state, startup in zip(UNITS, active, enabled, strict=True)
    ]
    return {"services": services, "any_active": "active" in active}
