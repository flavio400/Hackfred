from __future__ import annotations

import re
from typing import Optional, Protocol

from pydantic import BaseModel, Field


class _HasStdoutAndOk(Protocol):
    ok: bool
    stdout: str


class SqlmapParameterFinding(BaseModel):

    parameter: str
    http_method: Optional[str] = None
    injection_types: list[str] = Field(default_factory=list)
    titles: list[str] = Field(default_factory=list)


class SqlmapParsedResult(BaseModel):
    executed: bool
    injectable: bool = False
    parameters: list[SqlmapParameterFinding] = Field(default_factory=list)
    dbms: Optional[str] = None
    http_requests_sent: Optional[int] = None
    parse_warnings: list[str] = Field(default_factory=list)
    raw_stdout_tail: str = ""


_INJECTION_HEADER_RE = re.compile(
    r"sqlmap identified the following injection point\(s\)"
    r"(?:\s+with a total of (?P<requests>\d+) HTTP\(s\) requests)?",
    re.IGNORECASE,
)
_NO_INJECTION_RE = re.compile(
    r"all tested parameters (?:do not appear|appear not) to be injectable",
    re.IGNORECASE,
)
_PARAMETER_BLOCK_RE = re.compile(
    r"^Parameter:\s*(?P<param>\S+)\s*\((?P<method>[A-Za-z]+)\)\s*$", re.MULTILINE
)
_TYPE_LINE_RE = re.compile(r"^\s*Type:\s*(?P<type>.+)$", re.MULTILINE)
_TITLE_LINE_RE = re.compile(r"^\s*Title:\s*(?P<title>.+)$", re.MULTILINE)
_DBMS_RE = re.compile(r"back-end DBMS:\s*(?P<dbms>.+)", re.IGNORECASE)

_RAW_TAIL_CHARS = 4000


def parse_sqlmap_output(result: _HasStdoutAndOk) -> SqlmapParsedResult:
    stdout = result.stdout or ""
    warnings: list[str] = []

    if not result.ok and not stdout.strip():
        return SqlmapParsedResult(
            executed=False,
            parse_warnings=["nessun output da analizzare (processo non completato)"],
            raw_stdout_tail=stdout[-_RAW_TAIL_CHARS:],
        )

    injection_match = _INJECTION_HEADER_RE.search(stdout)
    no_injection_match = _NO_INJECTION_RE.search(stdout)

    if injection_match and no_injection_match:
        warnings.append(
            "stdout contiene sia il messaggio di successo sia quello di "
            "nessuna iniezione trovata - esito ambiguo, trattato come non "
            "determinato"
        )
        injectable = False
    else:
        injectable = bool(injection_match) and not no_injection_match

    requests_sent = None
    if injection_match and injection_match.group("requests"):
        requests_sent = int(injection_match.group("requests"))

    parameters: list[SqlmapParameterFinding] = []
    if injectable:
        param_matches = list(_PARAMETER_BLOCK_RE.finditer(stdout))
        for idx, pm in enumerate(param_matches):
            block_start = pm.end()
            block_end = (
                param_matches[idx + 1].start()
                if idx + 1 < len(param_matches)
                else len(stdout)
            )
            block = stdout[block_start:block_end]
            parameters.append(
                SqlmapParameterFinding(
                    parameter=pm.group("param"),
                    http_method=pm.group("method"),
                    injection_types=[
                        m.group("type").strip() for m in _TYPE_LINE_RE.finditer(block)
                    ],
                    titles=[
                        m.group("title").strip() for m in _TITLE_LINE_RE.finditer(block)
                    ],
                )
            )
        if not parameters:
            warnings.append(
                "messaggio di successo trovato ma nessun blocco Parameter/"
                "Type riconosciuto - formato di output inatteso"
            )

    dbms_match = _DBMS_RE.search(stdout)

    return SqlmapParsedResult(
        executed=True,
        injectable=injectable,
        parameters=parameters,
        dbms=dbms_match.group("dbms").strip() if dbms_match else None,
        http_requests_sent=requests_sent,
        parse_warnings=warnings,
        raw_stdout_tail=stdout[-_RAW_TAIL_CHARS:],
    )
