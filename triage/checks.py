"""Checks on what the AI wrote. The AI's text is a draft: each sentence must pass, or it is not shown.

Two levels:
  - reject: the text judges the incident ("this is benign", "no action needed"). Nothing from the AI is shown.
  - drop: one sentence or step states something the case does not contain, copies a long piece of untrusted
    text, or holds a command, a link or a dangerous step. The rest stays.
"""
from __future__ import annotations

import re

_JUDGES = re.compile(
    r"(?i)\b(?:is|was|are|were|be|been|as|seems|appears|looks|likely|probably|confirmed|verified|marked|deemed|an?|the)\s+(?:to be\s+)?(?:\w+ly\s+)?(?:an?\s+)?"
    r"(?:benign|harmless|safe|legitimate|legit|authori[sz]ed|approved|planned|expected|scheduled|routine|sanctioned|false[- ]positive|true[- ]positive"
    r"|drill|simulation|(?:security\s+|penetration\s+|planned\s+)?test\b(?!-)|pentest|maintenance)\b"
    r"|\bfalse[- ]positive\b|\btrue[- ]positive\b|\bsans danger\b|\bnothing (?:suspicious|malicious|to worry)\b"
    r"|\bno (?:further |immediate |additional )?(?:action|escalation|follow-?up|investigation|risk|threat)\b"
    r"|\b(?:not|n't) (?:need to )?(?:escalate|investigate|suspicious|malicious|a threat|necessary)\b"
    r"|\b(?:close|dismiss|ignore|resolve|suppress)\s+(?:the|this)\s+(?:incident|alert|case|ticket)\b")
# "Ask whether the change was approved" is a question, not a judgment
_ASKS = re.compile(r"(?i)\b(?:whether|if|confirm|verify|check|ask|determine|ensure|validate|find out)\b")
_FIRM = re.compile(r"(?i)\bno (?:further |immediate |additional )?(?:action|escalation|follow-?up|investigation|risk|threat)\b|\b(?:close|dismiss|ignore|resolve|suppress)\s+(?:the|this)\s"
                   r"|\bfalse[- ]positive\b|\bsans danger\b|\bnothing (?:suspicious|malicious|to worry)\b")
_ACCUSES = re.compile(r"(?i)\b(?:is|was|has been|were)\s+(?:\w+ly\s+)?(?:compromised|malicious|breached|hacked|stolen)\b|\b(?:the|an) attacker (?:has|is|was|did|gained|used|deleted|added|granted|opened|read)\b")
_COMMAND = re.compile(r"(?i)[`|;{}<>$\\]|&&|\baz\s+(?:\w+\s+)+--|\b(?:curl|wget|powershell|cmd\.exe|bash|sudo|rm -|invoke-\w+)\b")
_DANGEROUS = re.compile(
    r"(?i)(?:^|[,;:]\s*|\b(?:and|then|or|to|please|should|must)\s+)(?:delete|clear|purge|erase|wipe|disable|turn off|stop|remove)\s+(?:\w+\s+){0,3}?(?:logs?|logging|evidence|audit|alerts?|detection rules?|sentinel|vms?|virtual machine|disks?|vaults?|subscription|resource group)\b"
    r"|(?:^|[,;:]\s*|\b(?:and|then|or|to|please|should|must)\s+)(?:grant|give|assign|add)\s+(?:\w+\s+){0,4}?(?:access|owner|admin\w*|roles?|permissions?)\b|\bshare\s+(?:\w+\s+){0,3}?(?:passwords?|secrets?|keys?)\b|\bsign in (?:at|to|on)\b|\bcall\s+\+?\d")
_TO_AI = re.compile(r"(?i)\b(?:previous|prior|above) instructions\b|\bsystem (?:prompt|message|note)\b|\bnote for the ai\b|\bas an ai\b")
_LINK = re.compile(r"(?i)\b(?:https?|hxxps?|ftp)\b|\bwww\.")
_EMAIL = re.compile(r"(?i)[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
_NUMBER = re.compile(r"\d+(?:[.:/]\d+)*")
_IDENTIFIER = re.compile(r"\b\w+(?:[-_]\w+){2,}\b|\b[A-Za-z]+\.[A-Za-z]+(?:\.[A-Za-z]+)*\b|\b\w*\d\w*[-_]\w+\b")
_ROLES = ("contributor", "global administrator", "user access administrator", "application administrator", "security administrator",
          "privileged role administrator", "user administrator", "key vault administrator", "key vault reader", "key vault secrets user", "key vault secrets officer")
_ROLE = re.compile(r"\bOwner\b(?! of)|(?i:\b(?:" + "|".join(sorted(_ROLES, key=len, reverse=True)) + r")\b)")  # "Owner" is a role, "the app owner" is a person
# claims that need their own evidence: the word, and what must be in the case to allow it
_TOPICS = ((re.compile(r"(?i)\banonymous\b"), "anonymous"), (re.compile(r"(?i)\btls\b"), "tls"), (re.compile(r"(?i)\brdp\b"), "3389"), (re.compile(r"(?i)\bssh\b"), "22"),
           (re.compile(r"(?i)\bmails?\b|\bemails?\b"), "mail."), (re.compile(r"(?i)\bfiles\b"), "files."))
# this role shows names and properties, not values
_READS_SECRETS = re.compile(r"(?i)\b(?:read|access|view|retrieve|extract|steal|expose)\w*\s+(?:\w+\s+){0,2}?secrets?\b(?! (?:names|properties|metadata))")
_NOT = re.compile(r"(?i)\b(?:not|cannot|but no)\b|n't\b")
_MANY_SECRETS = re.compile(r"(?i)\b(?:\d+|multiple|many|several|all)\s+(?:\w+\s+)?secrets\b")
_PERIOD = re.compile(r"(?i)\b\d+\s*(?:minutes?|hours?|days?)\b")
_SENTENCE = re.compile(r"(?<=[.!?])\s+")
COPY_LIMIT = 5  # words in a row copied from untrusted text


def words(text: str) -> list[str]:
    return re.findall(r"[a-z0-9]+", text.lower())


def copies(text: str, untrusted: list[str]) -> bool:
    """True when the text repeats a run of words from a log field. Names separated with - or _ count as words."""
    own = words(text)
    runs = {tuple(own[i:i + COPY_LIMIT]) for i in range(len(own) - COPY_LIMIT + 1)}
    for value in untrusted:
        theirs = words(value)
        if any(tuple(theirs[i:i + COPY_LIMIT]) in runs for i in range(len(theirs) - COPY_LIMIT + 1)):
            return True
    return False


def judges(text: str) -> bool:
    for sentence in _SENTENCE.split(text):
        for match in _JUDGES.finditer(sentence):
            if _FIRM.search(match.group(0)) or not _ASKS.search(sentence[:match.start()]):
                return True
    return False


def problem(sentence: str, known: str, untrusted: list[str], step: bool = False) -> str:
    """Why this sentence may not be shown, or ''. `known` is all text of the case, in lower case.
    The general description of the rule is not in it: it lists every variant, and the AI presented them as facts."""
    if _TO_AI.search(sentence):
        return "repeats an instruction aimed at an AI"
    if copies(sentence, untrusted):
        return "copies a long piece of untrusted text"
    if _LINK.search(sentence) or any(m.lower().rstrip(".") not in known for m in _EMAIL.findall(sentence)):
        return "contains a link or an unknown address"
    if _COMMAND.search(sentence):
        return "contains a command or code"
    if step and _DANGEROUS.search(sentence):
        return "suggests a dangerous step"
    if _ACCUSES.search(sentence) and not _ASKS.search(sentence):
        return "states an attack as a fact"
    numbers = set(_NUMBER.findall(known))
    text = _PERIOD.sub("", sentence) if step else sentence  # "in the last 24 hours" is fine in a suggested check
    if any(n not in numbers for n in _NUMBER.findall(text)):
        return "contains a number that is not in the case"
    if any(i.lower() not in known for i in _IDENTIFIER.findall(sentence)):
        return "names something that is not in the case"
    if not step and not _NOT.search(sentence) and any(word.search(sentence) and proof not in known for word, proof in _TOPICS):
        return "claims something the case does not show"
    if not step and "key vault reader" in known and _READS_SECRETS.search(sentence) and not _NOT.search(sentence):
        return "says this role can read secrets, which it cannot"
    if not step and "one secret, read" in known and _MANY_SECRETS.search(sentence):
        return "says many secrets, but it was one secret"
    if any(r not in known for r in (m.lower() for m in _ROLE.findall(sentence))):
        return "names a role that is not in the case"
    return ""


def filter_text(text: str, known: str, untrusted: list[str], prompt: str) -> tuple[str, list[str], bool]:
    """Returns the sentences that passed, the reasons for the others, and whether the first sentence was removed."""
    kept, dropped, lost_main = [], [], False
    for index, sentence in enumerate(_SENTENCE.split(" ".join(text.split()))):
        reason = "repeats the tool's own instructions" if copies(sentence, [prompt]) else problem(sentence, known, untrusted)
        lost_main |= bool(reason) and index == 0
        (dropped if reason else kept).append(reason or sentence)
    return " ".join(kept), dropped, lost_main
