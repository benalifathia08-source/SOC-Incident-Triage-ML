"""Finds values that look private: IDs, email addresses and IP addresses outside the documentation ranges."""
import ipaddress
import re

_GUID = re.compile(r"(?i)\b[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}\b")
_EMAIL = re.compile(r"(?i)[\w.+#-]+@[\w.-]+")
_IP = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b(?!/)")  # 0.0.0.0/1 is a range in a firewall rule, not a person's address
_SAFE_NETS = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]


def private_looking(text: str) -> set[str]:
    found = set(_GUID.findall(text))
    found |= {m for m in (x.rstrip(".") for x in _EMAIL.findall(text)) if not m.lower().endswith((".example", ".test"))}
    for match in _IP.findall(text):
        try:
            address = ipaddress.ip_address(match)
        except ValueError:
            continue
        if not any(address in net for net in _SAFE_NETS):
            found.add(match)
    found |= set(re.findall(r"(?i)\w*(?:onmicrosoft|gmail|#ext#)\w*", text))
    return found
