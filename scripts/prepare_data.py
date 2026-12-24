"""Turn a private Sentinel export into clean, shareable cases.

    python scripts/prepare_data.py <export folder> <detections folder>

Reads only. Writes data/cases.json (what the tool may see), data/closures.json (how the analyst closed each
incident: never shown to the AI) and data/rules.json (severity, techniques and response steps of each rule).
The evidence of each case is looked up in the logs with the same conditions as the detection rule.
All names, addresses and IDs are replaced; anything unknown that looks private stops the script.
"""
from __future__ import annotations

import json
import re
import sys
from datetime import datetime, timedelta
from pathlib import Path

ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(ROOT))
from triage.privacy import private_looking  # noqa: E402

# parts of real resource names to replace, one per line; the file is private and never published
HIDE_FILE = ROOT / "private" / "names_to_hide.txt"
HIDE = HIDE_FILE.read_text(encoding="utf-8").split() if HIDE_FILE.exists() else None

# MITRE replaced these IDs; the detection rules may still use the old ones
RENAMED = {"T1562.007": "T1686.001", "T1562.008": "T1685.002", "T1562": "T1685"}

AZURE_ROLES = {
    "8e3af657-a8ff-443c-a75c-2fe8c4bcb635": "Owner",
    "18d7d88d-d35e-4fb5-a5c3-7773c20a72d9": "User Access Administrator",
    "f58310d9-a9f6-439a-9e8d-f62e7b41a168": "Role Based Access Control Administrator",
    "00482a5a-887f-4fb3-b363-3b7fe8e74483": "Key Vault Administrator",
    "b86a8fe4-44ce-4948-aee5-eccb2c155cd7": "Key Vault Secrets Officer",
    "4633458b-17de-408a-b874-0445c86b69e6": "Key Vault Secrets User",
    "21090545-7ca7-4776-b22c-e363652d74d2": "Key Vault Reader",
}
OPERATIONS = {
    "D01": ("roleassignments/write",), "D07": ("roleassignments/write",),
    "D02": ("diagnosticsettings/write", "diagnosticsettings/delete", "alertrules/delete", "workspaces/delete", "onboardingstates/delete"),
    "D03": ("networksecuritygroups/write", "securityrules/write"),
    "D04": ("runcommand/action", "runcommands/write"),
    "D05": ("storageaccounts/write",),
}
BASELINE = {"activity-to-law": ["Administrative", "Security", "Policy", "Alert"], "vault-audit-to-law": ["AuditEvent"],
            "blob-access-to-law": ["StorageRead", "StorageWrite", "StorageDelete"]}
RISKY = {"Directory.ReadWrite.All", "RoleManagement.ReadWrite.Directory", "AppRoleAssignment.ReadWrite.All", "Application.ReadWrite.All",
         "Mail.Read", "Mail.ReadWrite", "Mail.Send", "Files.Read.All", "Files.ReadWrite.All", "Sites.ReadWrite.All", "User.ReadWrite.All"}


def load(path: Path) -> list[dict]:
    raw = path.read_bytes()
    for encoding in ("utf-8-sig", "utf-16", "cp1252"):
        try:
            data = json.loads(raw.decode(encoding))
            break
        except (UnicodeError, ValueError):
            continue
    else:
        raise ValueError(f"cannot read {path.name}")
    if isinstance(data, list):
        return data
    table = data["tables"][0]
    names = [c["name"] for c in table["columns"]]
    return [dict(zip(names, row)) for row in table["rows"]]


def obj(value):
    return json.loads(value) if isinstance(value, str) and value.strip() else (value or {})


def when(text: str) -> datetime:
    return datetime.fromisoformat(text[:19])


class Cleaner:
    """Replaces private values. IP addresses get a stable number from the documentation ranges."""

    def __init__(self) -> None:
        self.ips: dict[str, str] = {}

    def ip(self, value: str) -> str:
        if not value:
            return ""
        return self.ips.setdefault(value, "203.0.113.10" if not self.ips else f"198.51.100.{len(self.ips)}")

    @staticmethod
    def account(value: str) -> str:
        value = value or ""
        if value.lower().startswith("lab-analyst"):
            return "lab-analyst@lab.example"
        return "admin@lab.example" if "@" in value else value

    @staticmethod
    def name(value: str) -> str:
        value = re.sub("|".join(map(re.escape, HIDE or [])) or r"(?!)", "demo", value or "")
        return re.sub(r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}", "id-removed", value)


def last(path: str, clean: Cleaner) -> str:
    return clean.name(path.rstrip("/").split("/")[-1])


def scope_of(entity: str) -> dict:
    head = re.split(r"(?i)/providers/microsoft\.authorization/", entity)[0]
    name = Cleaner.name(head.split("/")[-1])
    if "/providers/" in head:
        return {"scope": "Key Vault", "scope_name": name}
    if re.search(r"(?i)/resourcegroups/", head):
        return {"scope": "resource group", "scope_name": name}
    return {"scope": "whole subscription"}


def azure_details(rule: str, start: str, activity: list[dict], clean: Cleaner) -> dict:
    def is_op(row):
        return row["OperationNameValue"].lower().endswith(OPERATIONS[rule])

    def entity(row):
        return str(obj(row["Properties"]).get("entity", "")).lower()

    hits = [r for r in activity if is_op(r) and r["TimeGenerated"][:22] == start[:22] and r["ActivityStatusValue"] in ("Start", "Accept", "Success", "Accepted")]
    if not hits:
        raise ValueError(f"no event found for {rule} at {start}")
    hit = hits[0]
    target = entity(hit)
    request = next((r for r in activity if r["CorrelationId"] == hit["CorrelationId"] and r["ActivityStatusValue"] == "Start"
                    and is_op(r) and entity(r) == target), hit)
    body = obj(obj(request["Properties"]).get("requestbody", "{}"))
    props = body.get("properties", {}) if isinstance(body, dict) else {}
    details: dict = {}
    if rule in ("D01", "D07"):
        role = str(props.get("roleDefinitionId", "")).split("/")[-1].lower()
        details = {"role": AZURE_ROLES.get(role, "unknown role")} | scope_of(obj(request["Properties"])["entity"])
        details["given_to"] = "the caller itself" if rule == "D07" else "another " + str(props.get("principalType", "account")).lower()
    elif rule == "D02":
        operation = hit["OperationNameValue"].lower()
        setting = last(target, clean)
        details = {"changed_item": "Sentinel detection rule" if "alertrules" in operation else "log export", "item_name": setting}
        if operation.endswith("delete"):
            details["change"] = "deleted"
        else:
            kept = {x.get("category") for x in props.get("logs", []) if x.get("enabled")}
            missing = [c for c in BASELINE.get(setting, []) if c not in kept]
            details["change"] = "edited, no longer records: " + ", ".join(missing)
    elif rule == "D03":
        rules = props.get("securityRules") or [body]
        for item in rules:
            p = item.get("properties", {})
            if p.get("access") == "Allow" and p.get("direction") == "Inbound" and p.get("sourceAddressPrefix") in ("*", "Internet", "Any", "0.0.0.0/0", "0.0.0.0/1"):
                details = {"firewall_rule": last(target, clean), "open_port": str(p.get("destinationPortRange")), "allowed_source": p["sourceAddressPrefix"]}
    elif rule == "D04":
        details = {"vm": last(target, clean), "command": "text not recorded by Azure",
                   "outcome": "failed" if any(r["ActivityStatusValue"] == "Failure" for r in activity if r["CorrelationId"] == hit["CorrelationId"] and is_op(r)) else "succeeded"}
    elif rule == "D05":
        weak = [text for on, text in (
            (props.get("allowBlobPublicAccess") is True, "anonymous access allowed"),
            (props.get("allowSharedKeyAccess") is True, "account keys allowed"),
            (props.get("networkAcls", {}).get("defaultAction") == "Allow", "firewall open to all networks"),
            (props.get("minimumTlsVersion") in ("TLS1_0", "TLS1_1"), "old TLS version allowed")) if on]
        details = {"action": "settings changed", "storage_account": last(target, clean), "weakness": ", ".join(weak)}
    if not details or not all(details.values()):
        raise ValueError(f"incomplete evidence for {rule} at {start}: {details}")
    return details | {"_caller": hit["Caller"], "_ip": hit["CallerIpAddress"]}


def audit_details(rule: str, start: str, created: str, audit: list[dict], clean: Cleaner) -> dict:
    found = []
    for row in audit:
        operation = row["OperationName"]
        for target in obj(row["TargetResources"]):
            changes = {c["displayName"]: c for c in target.get("modifiedProperties", [])}
            new = {k: str(v.get("newValue") or "").strip('"') for k, v in changes.items()}
            if rule == "D08" and ("KeyDescription" in changes or "FederatedIdentityCredentials" in changes):
                key = "KeyDescription" if "KeyDescription" in changes else "FederatedIdentityCredentials"
                before, after = (len(obj(changes[key].get(s) or "[]")) for s in ("oldValue", "newValue"))
                if after > before:
                    kind = re.search(r"KeyType=(\w+)", str(changes[key]["newValue"]))
                    found.append((row, {"app": clean.name(target.get("displayName")), "credential_type": kind.group(1) if kind else "federated"}))
            elif rule == "D09" and "Add" in operation and "member to role" in operation and "Role.DisplayName" in new:
                found.append((row, {"role": new["Role.DisplayName"], "new_member": clean.account(target.get("userPrincipalName"))}))
            elif rule == "D10" and "Add app role assignment" in operation and new.get("AppRole.Value") in RISKY:
                found.append((row, {"app": clean.name(new.get("ServicePrincipal.DisplayName")), "permission": new["AppRole.Value"], "api": target.get("displayName")}))
    if start:
        found = [f for f in found if f[0]["TimeGenerated"][:21] == start[:21]]
    else:  # the alert is missing in the export: take the last matching event before the incident was opened
        found = [f for f in found if when(f[0]["TimeGenerated"]) < when(created)][-1:]
    if not found:
        raise ValueError(f"no event found for {rule} at {start}")
    row, details = found[0]
    who = obj(row["InitiatedBy"])
    person = who.get("user") or who.get("app") or {}
    return details | {"_caller": person.get("userPrincipalName") or person.get("displayName"), "_ip": person.get("ipAddress"), "_time": row["TimeGenerated"]}


def vault_details(start: str, vault: list[dict], clean: Cleaner) -> dict:
    end = when(start) + timedelta(seconds=1)
    reads = [r for r in vault if r["OperationName"] == "SecretGet" and str(r["HttpStatusCode"]) == "200"
             and end - timedelta(minutes=15) <= when(r["TimeGenerated"]) <= end]
    secrets = sorted({r["Id"].split("/secrets/")[1].split("/")[0] for r in reads})
    return {"vault": last(reads[0]["_ResourceId"], clean), "reads": f"one secret, read {len(reads)} times" if len(secrets) == 1 else f"{len(reads)} reads of {len(secrets)} different secrets", "secret_name": ", ".join(secrets),
            "client_program": reads[-1]["ClientInfo"], "_caller": "admin@", "_ip": reads[-1]["CallerIpAddress"]}


def read_rules(folder: Path) -> dict:
    """The rule files are simple enough for a few patterns, which saves a YAML package."""
    rules = {}
    for path in sorted(folder.glob("D*.yaml")):
        text = path.read_text(encoding="utf-8")
        note = re.search(r"techniques: \[(.*?)\] # (T[\d.]+)", text)
        steps = re.search(r"response:.*?\n(.*?)query:", text, re.S).group(1)
        description = re.search(r"description: >-\n(.*?)entities:", text, re.S).group(1)
        # a sentence such as "this is planted mistake 1" would tell the AI that the incident is a test
        kept = [x for x in re.split(r"(?<=\.)\s+", " ".join(description.split())) if not re.search(r"(?i)planted|\blab\b", x)]
        precise = RENAMED.get(note.group(2), note.group(2))
        family = precise.split(".")[0] if precise in RENAMED.values() else RENAMED["T1562"]
        rules[path.name[:3]] = {
            "title": re.search(r'name: "(.*?)"', text).group(1), "severity": re.search(r"severity: (\w+)", text).group(1),
            "description": " ".join(kept), "techniques": [family if t == "T1562" else t for t in re.findall(r"T\d+", note.group(1))], "precise_technique": precise,
            "response": re.findall(r'- "(.*?)"\n', steps)}
    return rules


def main(export: Path, detections: Path) -> None:
    alerts = {a["SystemAlertId"]: a for a in load(export / "SecurityAlert.json")}
    activity, audit, vault = (load(export / f) for f in ("AzureActivity.json", "AuditLogs.json", "AZKVAuditLogs.json"))
    activity.sort(key=lambda r: r["TimeGenerated"])
    audit.sort(key=lambda r: r["TimeGenerated"])
    latest: dict[int, dict] = {}
    for row in sorted(load(export / "SecurityIncident.json"), key=lambda r: r["LastModifiedTime"]):
        latest[int(row["IncidentNumber"])] = row
    clean, rules = Cleaner(), read_rules(detections)
    cases, closures, problems = [], {}, []
    for number, incident in sorted(latest.items()):
        rule = incident["Title"][:3]
        alert = alerts.get(obj(incident["AlertIds"])[0])
        start = alert["StartTime"] if alert else ""
        try:
            if rule in OPERATIONS:
                details = azure_details(rule, start, activity, clean)
            elif rule == "D06":
                details = vault_details(start, vault, clean)
            else:
                details = audit_details(rule, start, incident["CreatedTime"], audit, clean)
        except (ValueError, KeyError, IndexError) as error:
            problems.append(f"incident {number} ({rule}): {type(error).__name__} {error}")
            continue
        event_time = start or details["_time"]
        caller, ip = clean.account(details.pop("_caller")), clean.ip(details.pop("_ip"))
        details.pop("_time", None)
        cases.append({"id": f"INC-{number:02d}", "rule": rule, "title": incident["Title"][4:], "severity": incident["Severity"],
                      "event_time_utc": event_time[:19].replace("T", " "), "opened_utc": incident["CreatedTime"][:19].replace("T", " "),
                      "caller": caller, "caller_ip": ip, "details": details})
        closures[f"INC-{number:02d}"] = {"classification": incident["Classification"], "reason": incident["ClassificationReason"]}
    if problems:
        print("\n".join(problems))
        sys.exit("stopped: evidence missing, nothing written")
    for name, value in (("cases", cases), ("closures", closures), ("rules", rules)):
        text = json.dumps(value, indent=1, ensure_ascii=False) + "\n"
        leaks = private_looking(text)
        if leaks:
            sys.exit(f"stopped: {name} still holds private-looking values: {sorted(leaks)[:5]}")
        (ROOT / "data" / f"{name}.json").write_text(text, encoding="utf-8", newline="\n")
    print(f"{len(cases)} cases written")


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    if HIDE is None:
        sys.exit(f"stopped: create {HIDE_FILE.relative_to(ROOT)} first. Write the parts of your real resource names that must be replaced, one per line (an empty file means none).")
    main(Path(sys.argv[1]), Path(sys.argv[2]))
