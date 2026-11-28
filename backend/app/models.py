
from __future__ import annotations

import time
import uuid
from enum import Enum
from typing import Any, Literal, Optional

import re

from pydantic import BaseModel, Field, field_validator, model_validator


def new_id(prefix: str) -> str:
    return f"{prefix}_{uuid.uuid4().hex[:10]}"


class ChatMessage(BaseModel):
    role: str
    content: str
    name: Optional[str] = None
    tool_call_id: Optional[str] = None
    tool_calls: Optional[list[dict]] = None
    ts: float = Field(default_factory=time.time)


class ChatRequest(BaseModel):
    message: str


class OperationStatus(str, Enum):
    PENDING = "pending"
    APPROVED = "approved"
    DENIED = "denied"
    RUNNING = "running"
    DONE = "done"
    ERROR = "error"
    CANCELLED = "cancelled"


class Operation(BaseModel):
    id: str = Field(default_factory=lambda: new_id("op"))
    tool_name: str
    category: str
    args: dict[str, Any]
    description: str
    status: OperationStatus = OperationStatus.PENDING
    created_at: float = Field(default_factory=time.time)
    updated_at: float = Field(default_factory=time.time)
    result: Optional[Any] = None
    tool_call_id: Optional[str] = None
    hunt_id: Optional[str] = None


class HuntStatus(str, Enum):

    RUNNING = "running"
    AWAITING_OPERATION = "awaiting_operation"
    AWAITING_BATCH_APPROVAL = "awaiting_batch_approval"
    PAUSED = "paused"
    DONE = "done"
    ERROR = "error"
    STOPPED = "stopped"


class HuntRun(BaseModel):
    id: str = Field(default_factory=lambda: new_id("hunt"))
    origin: str
    origin_ref: str
    target: str
    status: HuntStatus = HuntStatus.RUNNING
    iteration: int = 0
    pending_operation_ids: list[str] = Field(default_factory=list)
    pending_batch: Optional[dict] = None
    pending_test_batch: Optional[dict] = None
    pending_access_matrix: Optional[dict] = None
    last_checkpoint_id: Optional[str] = None
    status_before_resume: Optional[HuntStatus] = None
    tool_usage: dict[str, int] = Field(default_factory=dict)
    attached_file_ids: list[str] = Field(default_factory=list)
    seeded_file_ids: list[str] = Field(default_factory=list)
    created_at: float = Field(default_factory=time.time)
    updated_at: float = Field(default_factory=time.time)


class HuntCheckpoint(BaseModel):
    id: str = Field(default_factory=lambda: new_id("checkpoint"))
    hunt_id: str
    iteration: int
    summary: str
    created_at: float = Field(default_factory=time.time)


class TestBatchCandidateStatus(str, Enum):

    PROPOSED = "proposed"
    APPROVED = "approved"
    DENIED = "denied"
    REMOVED = "removed"
    DONE = "done"
    ERROR = "error"


class TestBatchCandidate(BaseModel):
    id: str = Field(default_factory=lambda: new_id("cand"))
    hunt_id: str
    target: str
    tool_name: str
    args: dict[str, Any]
    rationale: str
    status: TestBatchCandidateStatus = TestBatchCandidateStatus.PROPOSED
    subject_node_id: str = ""
    operation_id: Optional[str] = None
    # o del motivo del rifiuto (se DENIED/REMOVED con reason) - per mostrarlo
    result_preview: Optional[Any] = None
    created_at: float = Field(default_factory=time.time)
    updated_at: float = Field(default_factory=time.time)


class AnalysisSignal(BaseModel):
    target: str
    vector_type: str
    evidence_ref: str
    suggested_test: str
    endpoint: str
    param: Optional[str] = None
    confidence: int = Field(default=3, ge=1, le=5)

    @field_validator("endpoint")
    @classmethod
    def _endpoint_not_blank(cls, v: str) -> str:
        if not v.strip():
            raise ValueError("endpoint non può essere vuoto o solo whitespace")
        return v


class CapabilityType(str, Enum):
    FILE_READ = "file_read"
    FILE_WRITE = "file_write"
    SSRF = "ssrf"
    SQLI_BOOLEAN = "sqli_boolean"
    SQLI_ERROR = "sqli_error"
    AUTH_BYPASS = "auth_bypass"
    IDOR = "idor"
    DESERIALIZE_UNTRUSTED = "deserialize_untrusted"
    XXE = "xxe"
    COMMAND_INJECTION = "command_injection"
    PATH_TRAVERSAL = "path_traversal"
    CREDENTIAL_LEAK = "credential_leak"
    RCE = "rce"
    PRIV_ESC = "priv_esc"
    OPEN_REDIRECT = "open_redirect"
    CORS_MISCONFIG = "cors_misconfig"
    JWT_FORGE = "jwt_forge"
    RACE_CONDITION = "race_condition"
    XSS_STORED = "xss_stored"
    INFO_DISCLOSURE = "info_disclosure"
    SSTI = "ssti"
    XSS_REFLECTED = "xss_reflected"
    LDAP_INJECTION = "ldap_injection"
    XPATH_INJECTION = "xpath_injection"
    PROTOTYPE_POLLUTION = "prototype_pollution"
    REQUEST_SMUGGLING = "request_smuggling"
    CACHE_POISONING = "cache_poisoning"
    HOST_HEADER_INJECTION = "host_header_injection"
    CRLF_INJECTION = "crlf_injection"
    GRAPHQL_ABUSE = "graphql_abuse"
    MASS_ASSIGNMENT = "mass_assignment"
    PADDING_ORACLE = "padding_oracle"
    # leak - rendeva invisibile il vero tipo di superficie e impediva al
    NOSQL_INJECTION = "nosql_injection"
    CSRF = "csrf"
    DOM_XSS = "dom_xss"
    DOM_CLOBBERING = "dom_clobbering"
    POSTMESSAGE_MISCONFIG = "postmessage_misconfig"
    SERVICE_WORKER_ABUSE = "service_worker_abuse"
    WEBSOCKET_ABUSE = "websocket_abuse"
    SUBDOMAIN_TAKEOVER = "subdomain_takeover"
    CLOUD_KEY_EXPOSURE = "cloud_key_exposure"
    VULNERABLE_DEPENDENCY = "vulnerable_dependency"
    PARAMETER_POLLUTION = "parameter_pollution"
    OAUTH_MISCONFIG = "oauth_misconfig"
    SESSION_FIXATION = "session_fixation"


class CapabilityStatus(str, Enum):
    OPEN = "open"
    TESTING = "testing"
    CONFIRMED = "confirmed"
    DEAD_END = "dead_end"


class CapabilityNode(BaseModel):
    id: str = Field(default_factory=lambda: new_id("cap"))
    hunt_id: str
    capability_type: CapabilityType
    target: str
    params: dict[str, str] = Field(default_factory=dict)
    evidence: str = ""
    confidence: int = Field(default=3, ge=1, le=5)
    observed_at: float = Field(default_factory=time.time)
    source: str = "manual"
    status: CapabilityStatus = CapabilityStatus.OPEN


class CapabilityNodeCandidate(BaseModel):
    capability_type: CapabilityType
    target: str
    params: dict[str, str] = Field(default_factory=dict)
    evidence: str
    confidence: int = Field(ge=1, le=5)
    confidence_reason: str

    @field_validator("evidence")
    @classmethod
    def _evidence_must_reference_a_chunk(cls, v: str) -> str:
        if not re.match(r"^chunk#\d+:\s*\S", v):
            raise ValueError(
                "evidence deve essere nel formato 'chunk#<indice>: <frammento "
                "letterale>' (riferimento a un chunk già visto con "
                f"get_js_chunk_detail/search_js_library), ricevuto: {v!r}"
            )
        return v
        

class HttpCapabilityNodeCandidate(BaseModel):
    capability_type: CapabilityType
    target: str
    params: dict[str, str] = Field(default_factory=dict)
    evidence: str
    confidence: int = Field(ge=1, le=5)
    confidence_reason: str

    @field_validator("evidence")
    @classmethod
    def _evidence_must_reference_requests(cls, v: str) -> str:
        if not re.match(r"^request#\d+(?:\s*,\s*request#\d+)*:\s*\S", v):
            raise ValueError(
                "evidence deve essere nel formato 'request#<indice>: <frammento "
                "letterale>', o 'request#<i>, request#<j>: <frammento letterale>' "
                "per un confronto fra due richieste (es. idor/auth_bypass), "
                "riferimento a richieste già viste con parse_uploaded_file/"
                f"get_request_detail in questa conversazione. Ricevuto: {v!r}"
            )
        return v


class CapabilityEdge(BaseModel):
    id: str = Field(default_factory=lambda: new_id("edge"))
    hunt_id: str
    source_node_id: str
    target_node_id: str
    technique_id: str
    created_at: float = Field(default_factory=time.time)


class ChainStatus(str, Enum):
    PROPOSED = "proposed"
    APPROVED = "approved"
    EXECUTING = "executing"
    CONFIRMED = "confirmed"
    FAILED = "failed"


class ChainBudget(BaseModel):
    max_requests: Optional[int] = None
    max_duration_seconds: Optional[float] = None


class Chain(BaseModel):
    id: str = Field(default_factory=lambda: new_id("chain"))
    hunt_id: str
    nodes: list[CapabilityNode] = Field(default_factory=list)
    edges: list[CapabilityEdge] = Field(default_factory=list)
    technique_ids: list[str] = Field(default_factory=list)
    score: float
    score_detail: dict = Field(default_factory=dict)
    status: ChainStatus = ChainStatus.PROPOSED
    budget: Optional[ChainBudget] = None
    failure_reason: Optional[str] = None
    created_at: float = Field(default_factory=time.time)
    updated_at: float = Field(default_factory=time.time)

    @property
    def root_node(self) -> CapabilityNode:
        return self.nodes[0]

    @property
    def final_node(self) -> CapabilityNode:
        return self.nodes[-1]




class ChainBatchStatus(str, Enum):
    PROPOSED = "proposed"
    APPROVED = "approved"
    EXECUTING = "executing"
    CONFIRMED = "confirmed"
    FAILED = "failed"


class ChainBatch(BaseModel):
    id: str = Field(default_factory=lambda: new_id("chain_batch"))
    chain_ids: list[str] = Field(default_factory=list)
    status: ChainBatchStatus = ChainBatchStatus.PROPOSED
    aggregate_budget: ChainBudget
    created_at: float = Field(default_factory=time.time)
    updated_at: float = Field(default_factory=time.time)


class HopVerificationOutcome(str, Enum):
    STUBBED = "stubbed"
    SUCCESS = "success"
    FAILURE = "failure"
    ERROR = "error"
    # response porta invece {"reroute": True, "reason": <failure_reason
    REROUTED = "rerouted"


class ReplayLogEntry(BaseModel):
    id: str = Field(default_factory=lambda: new_id("replaylog"))
    chain_id: str
    hop_index: int
    request: dict[str, Any] = Field(default_factory=dict)
    response: dict[str, Any] = Field(default_factory=dict)
    timestamp: float = Field(default_factory=time.time)
    verification_outcome: HopVerificationOutcome = HopVerificationOutcome.STUBBED


class TechniqueStats(BaseModel):
    technique_id: str
    successes: int = 0
    failures: int = 0

    @property
    def total(self) -> int:
        return self.successes + self.failures

    @property
    def success_rate(self) -> Optional[float]:
        return self.successes / self.total if self.total else None


class TechniqueAttempt(BaseModel):

    id: str = Field(default_factory=lambda: new_id("attempt"))
    hunt_id: str
    chain_id: str
    node_id: str = ""
    node_key: str = ""
    technique_id: str
    hop_index: int = 0
    target: str = ""
    outcome: HopVerificationOutcome = HopVerificationOutcome.STUBBED
    evidence_ref: str = ""
    created_at: float = Field(default_factory=time.time)


class TechniqueStackStats(BaseModel):

    technique_id: str
    stack: str
    successes: int = 0
    failures: int = 0

    @property
    def total(self) -> int:
        return self.successes + self.failures

    @property
    def success_rate(self) -> Optional[float]:
        return self.successes / self.total if self.total else None


class OperatorFeedback(BaseModel):

    id: str = Field(default_factory=lambda: new_id("fb"))
    hunt_id: str = ""
    kind: str
    ref_id: str
    decision: str
    reason: str = ""
    target: str = ""
    subject_node_id: str = ""
    payload: dict[str, Any] = Field(default_factory=dict)
    created_at: float = Field(default_factory=time.time)


class OutOfBandCallback(BaseModel):
    id: str = Field(default_factory=lambda: new_id("oob"))
    token: str
    chain_id: Optional[str] = None
    edge_id: Optional[str] = None
    received_at: float = Field(default_factory=time.time)
    raw: dict[str, Any] = Field(default_factory=dict)


class SiteAsset(BaseModel):
    id: str = Field(default_factory=lambda: new_id("asset"))
    host: str
    scheme: Optional[str] = None
    port: Optional[int] = None
    path: Optional[str] = None
    url: Optional[str] = None
    status_code: Optional[int] = None
    title: Optional[str] = None
    technologies: list[str] = Field(default_factory=list)
    service: Optional[str] = None
    methods: list[str] = Field(default_factory=list)
    params: list[str] = Field(default_factory=list)
    notes: list[str] = Field(default_factory=list)
    source_tools: list[str] = Field(default_factory=list)
    first_seen: float = Field(default_factory=time.time)
    last_seen: float = Field(default_factory=time.time)


class ScopeTarget(BaseModel):
    id: str = Field(default_factory=lambda: new_id("scope"))
    pattern: str
    note: str = ""
    created_at: float = Field(default_factory=time.time)


class UploadedFile(BaseModel):
    id: str = Field(default_factory=lambda: new_id("file"))
    filename: str
    path: str
    size: int
    content_type: str
    kind: str = "http_dump"
    uploaded_at: float = Field(default_factory=time.time)
    parsed: bool = False
    analysis_summary: str = ""
    analysis_signals: list[dict] = Field(default_factory=list)


class RawCapture(BaseModel):
    id: str = Field(default_factory=lambda: new_id("capture"))
    source_path: str
    file_mtime: float
    content_hash: str
    size_bytes: int
    raw_text: str
    filtered_text: str
    filters_applied: list[str] = Field(default_factory=list)
    captured_at: float = Field(default_factory=time.time)
    status: Literal["pending", "analyzed"] = "pending"

    analysis_summary: str = ""
    capability_node_candidates: list[dict] = Field(default_factory=list)
    technique_suggestions: list[dict] = Field(default_factory=list)
    retry_count: int = 0
    last_error: str = ""


class TechniqueSuggestionFromCapture(BaseModel):
    capability_type: CapabilityType
    params: dict[str, str] = Field(default_factory=dict)
    pattern_description: str
    supporting_excerpt: str
    confidence: int = Field(ge=1, le=5)
    confidence_reason: str

    @field_validator("pattern_description", "supporting_excerpt")
    @classmethod
    def _not_blank(cls, v: str) -> str:
        if not v or not v.strip():
            raise ValueError("non può essere vuoto o solo whitespace")
        return v




class TechniquePrecondition(BaseModel):
    capability_type: CapabilityType
    params_pattern: dict[str, str] = Field(default_factory=dict)


class TechniquePostcondition(BaseModel):
    capability_type: CapabilityType
    params_derivation: dict[str, str] = Field(default_factory=dict)


class TechniqueRequestLeg(BaseModel):
    role: str
    target_hint: str = ""
    method: str = ""
    notes: str = ""
    bindings: dict[str, str] = Field(default_factory=dict)
    repeat: int = Field(default=1, ge=1)
    # (race condition - richiede repeat>=2 e notes non vuoto, vedi sopra)
    # replay_harness.execute_chain (stop_reason
    concurrency: str = "sequential"




class ToolName(str, Enum):
    SQLMAP = "sqlmap"
    NUCLEI = "nuclei"


class ToolArgSpec(BaseModel):
    flag: str
    value_template: str = ""


class ToolInvocationTemplate(BaseModel):
    tool_name: ToolName
    target_param: str = "target"
    fixed_args: list[ToolArgSpec] = Field(default_factory=list)
    operator_notice: str = Field(..., min_length=20)




class BrowserActionKind(str, Enum):
    NAVIGATE = "navigate"
    CLICK = "click"
    FILL = "fill"
    WAIT_FOR_SELECTOR = "wait_for_selector"
    SUBMIT = "submit"


class BrowserActionTemplate(BaseModel):
    action: BrowserActionKind
    url_template: str = ""
    selector_template: str = ""
    value_template: str = ""
    timeout_seconds: float = 10.0


class BrowserInvocationTemplate(BaseModel):
    target_param: str = "target"
    actions: list[BrowserActionTemplate] = Field(default_factory=list)
    operator_notice: str = Field(..., min_length=20)


class TechniquePayloadTemplate(BaseModel):
    description: str = ""
    method: str = ""
    target_hint: str = ""
    notes: str = ""
    legs: list[TechniqueRequestLeg] = Field(default_factory=list)
    baseline_target_hint: str = ""
    baseline_method: str = ""


class VerificationType(str, Enum):
    STATUS_CODE = "status_code"
    BODY_CONTAINS = "body_contains"
    HEADER_PRESENT = "header_present"
    HEADER_ABSENT = "header_absent"
    BODY_REGEX = "body_regex"
    DIFF_BETWEEN_REQUESTS = "diff_between_requests"
    OUT_OF_BAND_CALLBACK = "out_of_band_callback"
    CONCURRENT_DUPLICATE_SUCCESS = "concurrent_duplicate_success"
    TIME_BASED_ANOMALY = "time_based_anomaly"
    TOOL_OUTPUT_CONTAINS = "tool_output_contains"
    TOOL_OUTPUT_REGEX = "tool_output_regex"
    TOOL_EXIT_CODE = "tool_exit_code"
    TOOL_SQLMAP_INJECTABLE = "tool_sqlmap_injectable"
    # "dialog", metodo+url per "network_request", i nodeName aggiunti/
    DOM_EVENT_OBSERVED = "dom_event_observed"


TOOL_BACKED_VERIFICATION_TYPES = frozenset(
    {
        VerificationType.TOOL_OUTPUT_CONTAINS,
        VerificationType.TOOL_OUTPUT_REGEX,
        VerificationType.TOOL_EXIT_CODE,
        VerificationType.TOOL_SQLMAP_INJECTABLE,
    }
)

BROWSER_BACKED_VERIFICATION_TYPES = frozenset(
    {
        VerificationType.DOM_EVENT_OBSERVED,
    }
)


class PayloadConstraints(BaseModel):
    host_patterns: list[str] = Field(default_factory=list)
    url_pattern: Optional[str] = None
    method_pattern: Optional[str] = None
    body_pattern: Optional[str] = None


class TechniqueVerification(BaseModel):
    type: VerificationType
    expected: str = ""


class TechniqueStatus(str, Enum):

    ACTIVE = "active"
    QUARANTINE = "quarantine"
    DEPRECATED = "deprecated"


class Technique(BaseModel):
    id: str
    name: str
    precondition: TechniquePrecondition
    postcondition: TechniquePostcondition
    payload_template: TechniquePayloadTemplate = Field(default_factory=TechniquePayloadTemplate)
    payload_constraints: PayloadConstraints = Field(default_factory=PayloadConstraints)
    verification: Optional[TechniqueVerification] = None
    confidence_baseline: int = Field(default=3, ge=1, le=5)
    notes: str = ""
    risk_level: int = Field(default=3, ge=1, le=5)
    status: TechniqueStatus = TechniqueStatus.ACTIVE
    source: Literal["curated", "generated", "imported"] = "curated"
    family: str = ""
    tags: list[str] = Field(default_factory=list)
    validation_sample: str = ""
    execution_kind: Literal["http", "tool", "browser"] = "http"
    tool_invocation: Optional[ToolInvocationTemplate] = None
    browser_invocation: Optional[BrowserInvocationTemplate] = None

    @model_validator(mode="after")
    def _execution_kind_consistency(self) -> "Technique":
        if self.verification is None:
            if self.execution_kind != "http":
                raise ValueError(
                    "verification assente ammessa solo con execution_kind=='http' "
                    "(gli hop tool/browser interpretano un risultato che richiede "
                    "un verificatore dichiarato; l'esito senza verificatore è "
                    "giudicato dal ruolo LLM 'verdetto' solo sul percorso a "
                    "richiesta singola)"
                )
            if self.payload_template.legs:
                raise ValueError(
                    "verification assente non combinabile con payload_template.legs "
                    "non vuoto: un hop a N richieste è valutato dall'aggregato con "
                    "un criterio deterministico dichiarato, mai dal verdetto LLM"
                )
            if self.tool_invocation is not None or self.browser_invocation is not None:
                raise ValueError(
                    "verification assente non combinabile con tool_invocation/"
                    "browser_invocation (vedi execution_kind sopra)"
                )
            return self
        if self.execution_kind == "tool" and self.tool_invocation is None:
            raise ValueError(
                "execution_kind=='tool' richiede tool_invocation valorizzato"
            )
        if self.execution_kind != "tool" and self.tool_invocation is not None:
            raise ValueError(
                f"tool_invocation richiede execution_kind=='tool' esplicito "
                f"(trovato execution_kind={self.execution_kind!r})"
            )
        if self.execution_kind == "browser" and self.browser_invocation is None:
            raise ValueError(
                "execution_kind=='browser' richiede browser_invocation valorizzato"
            )
        if self.execution_kind != "browser" and self.browser_invocation is not None:
            raise ValueError(
                f"browser_invocation richiede execution_kind=='browser' esplicito "
                f"(trovato execution_kind={self.execution_kind!r})"
            )
        is_tool_verification = self.verification.type in TOOL_BACKED_VERIFICATION_TYPES
        is_browser_verification = self.verification.type in BROWSER_BACKED_VERIFICATION_TYPES
        if self.execution_kind == "tool" and not is_tool_verification:
            raise ValueError(
                "execution_kind=='tool' richiede verification.type fra "
                f"{sorted(t.value for t in TOOL_BACKED_VERIFICATION_TYPES)}"
            )
        if self.execution_kind == "browser" and not is_browser_verification:
            raise ValueError(
                "execution_kind=='browser' richiede verification.type fra "
                f"{sorted(t.value for t in BROWSER_BACKED_VERIFICATION_TYPES)}"
            )
        if self.execution_kind == "http" and (is_tool_verification or is_browser_verification):
            raise ValueError(
                f"verification.type {self.verification.type!r} richiede "
                "execution_kind!='http' (interpreta l'esito di un processo o "
                "di una sessione browser, non una risposta HTTP)"
            )
        return self




class TechniqueDraftStatus(str, Enum):
    PROPOSED = "proposed"
    ACCEPTED = "accepted"
    REJECTED = "rejected"


class TechniqueDraftSource(BaseModel):
    kind: Literal["orphan_node", "recurring_failure"]

    capability_node_id: Optional[str] = None
    hunt_id: Optional[str] = None
    capability_type: Optional[CapabilityType] = None
    params: dict[str, str] = Field(default_factory=dict)

    technique_id: Optional[str] = None
    failure_reason: Optional[str] = None
    chain_ids: list[str] = Field(default_factory=list)
    # due Chain diverse possono condividere (technique_id, failure_reason)
    hop_indices: list[int] = Field(default_factory=list)
    occurrence_count: Optional[int] = None

    @model_validator(mode="after")
    def _source_kind_consistency(self) -> "TechniqueDraftSource":
        orphan_fields_set = any(
            v is not None
            for v in (self.capability_node_id, self.hunt_id, self.capability_type)
        ) or bool(self.params)
        failure_fields_set = any(
            v is not None for v in (self.technique_id, self.failure_reason, self.occurrence_count)
        ) or bool(self.chain_ids) or bool(self.hop_indices)

        if self.kind == "orphan_node":
            if not (self.capability_node_id and self.hunt_id and self.capability_type):
                raise ValueError(
                    "kind=='orphan_node' richiede capability_node_id, hunt_id "
                    "e capability_type valorizzati"
                )
            if failure_fields_set:
                raise ValueError(
                    "kind=='orphan_node' non deve valorizzare i campi di "
                    "kind=='recurring_failure' (technique_id, failure_reason, "
                    "chain_ids, hop_indices, occurrence_count)"
                )
        else:
            if not (self.technique_id and self.failure_reason and self.chain_ids):
                raise ValueError(
                    "kind=='recurring_failure' richiede technique_id, "
                    "failure_reason e almeno una chain_ids"
                )
            if len(self.hop_indices) != len(self.chain_ids):
                raise ValueError(
                    "hop_indices deve avere la stessa lunghezza di chain_ids "
                    "(un hop_index per ogni chain del pattern)"
                )
            if self.occurrence_count is None:
                raise ValueError(
                    "kind=='recurring_failure' richiede occurrence_count valorizzato"
                )
            if orphan_fields_set:
                raise ValueError(
                    "kind=='recurring_failure' non deve valorizzare i campi di "
                    "kind=='orphan_node' (capability_node_id, hunt_id, "
                    "capability_type, params)"
                )
        return self


class TechniqueDraft(BaseModel):
    id: str = Field(default_factory=lambda: new_id("draft"))
    source: TechniqueDraftSource
    status: TechniqueDraftStatus = TechniqueDraftStatus.PROPOSED
    yaml_draft: str = ""
    # Vuoto per default. reason="" è una reject VALIDA (motivo facoltativo,
    # stesso principio di AccessMatrixDenyRequest.reason in main.py): questo
    reject_reason: str = ""
    generation_attempts: int = 0
    created_at: float = Field(default_factory=time.time)
    updated_at: float = Field(default_factory=time.time)



class EvidenceHopRecord(BaseModel):
    hop_index: int
    technique_id: str
    technique_name: str
    execution_kind: Literal["http", "tool", "browser"]
    verification_type: str
    verification_expected: str
    verification_outcome: HopVerificationOutcome
    request: dict[str, Any] = Field(default_factory=dict)
    response: dict[str, Any] = Field(default_factory=dict)
    timestamp: float
    screenshot_dir: Optional[str] = None
    oob_callback: Optional[dict[str, Any]] = None
    superseded_attempt_entry_ids: list[str] = Field(default_factory=list)
    content_sha256: str


class EvidenceRerouteRecord(BaseModel):
    entry_id: str
    hop_index: int
    reason: str
    new_technique_ids: list[str] = Field(default_factory=list)
    timestamp: float


class EvidenceBundle(BaseModel):
    id: str = Field(default_factory=lambda: new_id("evidence"))
    chain_id: str
    hunt_id: str
    chain_status: ChainStatus
    chain_score: float
    chain_score_detail: dict = Field(default_factory=dict)
    nodes: list[CapabilityNode] = Field(default_factory=list)
    edges: list[CapabilityEdge] = Field(default_factory=list)
    technique_ids: list[str] = Field(default_factory=list)
    techniques: list[Technique] = Field(default_factory=list)
    hops: list[EvidenceHopRecord] = Field(default_factory=list)
    reroutes: list[EvidenceRerouteRecord] = Field(default_factory=list)
    generated_at: float = Field(default_factory=time.time)
    bundle_sha256: str




class CoverageScore(BaseModel):
    technique_id: str
    success_probability: float = Field(ge=0.0, le=1.0)
    risk_level: int = Field(ge=1, le=5)
    estimated_cost_seconds: float = Field(ge=0.0)
    never_tried_bonus: float = Field(ge=0.0, le=1.0)
    total_score: float = Field(ge=0.0, le=1.0)
    breakdown: dict = Field(default_factory=dict)
    specificity_component: float = Field(default=0.0, ge=0.0, le=1.0)
    health_component: float = Field(default=1.0, ge=0.0, le=1.0)
    confidence_component: float = Field(default=0.6, ge=0.0, le=1.0)
    effective_status: str = "active"


class MassAnalysisStatus(str, Enum):
    RUNNING = "running"
    PAUSED = "paused"
    STOPPED = "stopped"
    DONE = "done"
    ERROR = "error"


class MassAnalysisRun(BaseModel):
    id: str = Field(default_factory=lambda: new_id("mass"))
    directory: str
    status: MassAnalysisStatus = MassAnalysisStatus.RUNNING
    current_index: int = 0
    total_files: int = 0
    processed_files: list[str] = Field(default_factory=list)
    files: list[str] = Field(default_factory=list)
    nodes_created: int = 0
    created_at: float = Field(default_factory=time.time)
    updated_at: float = Field(default_factory=time.time)
    error_message: Optional[str] = None
    recursive: bool = False
    file_types: list[str] = Field(default_factory=list)
    hunt_id: Optional[str] = None
    file_results: list[dict] = Field(default_factory=list)
    final_report: Optional[str] = None
    final_report_generated_at: Optional[float] = None
    final_report_partial: bool = False
