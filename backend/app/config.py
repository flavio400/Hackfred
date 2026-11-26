import os
from dataclasses import dataclass, field
from pathlib import Path

from dotenv import load_dotenv

# .env alla radice del repository. Le variabili già presenti nell'ambiente
# hanno la precedenza sul file (override=False).
_PROJECT_ROOT = Path(__file__).resolve().parents[2]
load_dotenv(_PROJECT_ROOT / ".env", override=False)

# Modelli "core" (hunt/curation/fast_capture): default fissi, ma sovrascrivibili
# da env (HUNT_MODEL / CURATION_MODEL / FAST_CAPTURE_MODEL) per poter puntare
# a un provider/modello diverso senza toccare codice (vedi LLM_PROVIDER).
HUNT_MODEL = os.getenv("HUNT_MODEL", "gpt-oss:20b-24k")

CURATION_MODEL = os.getenv("CURATION_MODEL", "gpt-oss:20b-16k")

FAST_CAPTURE_MODEL = os.getenv("FAST_CAPTURE_MODEL", "gpt-oss:20b-16k")


def _int_or_none(name: str) -> int | None:
    v = os.getenv(name)
    return int(v) if v else None


def _csv(name: str, default: str) -> tuple[str, ...]:
    raw = os.getenv(name) or default
    return tuple(x.strip() for x in raw.split(",") if x.strip())


def _csv_floats(name: str, default: str) -> tuple[float, ...]:
    return tuple(float(x) for x in _csv(name, default))


@dataclass
class LLMProfile:
    model: str
    request_timeout_seconds: int
    num_ctx: int | None


@dataclass
class Settings:
    hackfred_password: str = os.getenv("HACKFRED_PASSWORD", "hackfred")
    auth_token_ttl_seconds: int = int(os.getenv("AUTH_TOKEN_TTL_SECONDS", str(12 * 3600)))

    # Provider LLM attivo: "ollama" | "llama" (alias: llamacpp/llama.cpp) | "openai" | "auto"
    llm_provider: str = os.getenv("LLM_PROVIDER", "ollama")

    llm_base_url: str = os.getenv("LLM_BASE_URL", "http://127.0.0.1:11434/v1")
    llm_api_key: str = os.getenv("LLM_API_KEY", "ciao")
    llm_temperature: float = float(os.getenv("LLM_TEMPERATURE", "0.2"))

    # --- Anti-loop del reasoning (condiviso fra TUTTI i profili, stesso
    # reasoning_content/<think> separato dal content finale, vedi
    # llm_client._chat_streaming_with_reasoning) possono entrare in un loop
    llm_repeat_penalty: float = float(os.getenv("LLM_REPEAT_PENALTY", "1.15"))
    llm_repeat_last_n: int = int(os.getenv("LLM_REPEAT_LAST_N", "256"))
    # assoluto ai caratteri di reasoning accumulati in UNA SOLA chiamata
    # e solleva LLMReasoningLoopError (vedi llm_client.py) invece di
    llm_reasoning_max_chars: int = int(os.getenv("LLM_REASONING_MAX_CHARS", "20000"))
    # caratteri) si ripete nel reasoning accumulato finora. Pensato per
    llm_reasoning_repeat_line_prefix_chars: int = int(
        os.getenv("LLM_REASONING_REPEAT_LINE_PREFIX_CHARS", "40")
    )
    llm_reasoning_repeat_min_occurrences: int = int(
        os.getenv("LLM_REASONING_REPEAT_MIN_OCCURRENCES", "6")
    )
    # ripetere più volte in un reasoning lungo ma non degenerato farebbero
    llm_reasoning_repeat_min_line_chars: int = int(
        os.getenv("LLM_REASONING_REPEAT_MIN_LINE_CHARS", "16")
    )
    # LLMReasoningLoopError scatta, prima di propagare l'errore al chiamante
    llm_reasoning_loop_max_retries: int = int(
        os.getenv("LLM_REASONING_LOOP_MAX_RETRIES", "1")
    )

    # un num_predict esplicito (default None ovunque): un ruolo reasoning
    # reasoning di gpt-oss conta nel num_ctx e si mangia la riserva PRIMA
    # che la tool call parta (misurato: ~6266 caratteri di reasoning ≈
    llm_generation_reserve_tokens: int = int(
        os.getenv("LLM_GENERATION_RESERVE_TOKENS", "4096")
    )
    llm_context_chars_per_token: float = float(
        os.getenv("LLM_CONTEXT_CHARS_PER_TOKEN", "4.0")
    )
    llm_default_num_ctx: int = int(os.getenv("LLM_DEFAULT_NUM_CTX", "8192"))
    llm_context_signal_patterns: tuple = (
        r"eval\s*\(", r"innerHTML", r"document\.write", r"new\s+Function",
        r"apiKey|api_key|apikey", r"secret|token|password|bearer",
        r"https?://[A-Za-z0-9.\-]+", r"postMessage", r"localStorage|sessionStorage",
        r"__proto__|prototype\s*\[", r"Access-Control-Allow-",
    )
    llm_context_sliding_window_k: int = int(
        os.getenv("LLM_CONTEXT_SLIDING_WINDOW_K", "3")
    )
    llm_context_output_files_max_chars: int = int(
        os.getenv("LLM_CONTEXT_OUTPUT_FILES_MAX_CHARS", "6000")
    )
    dirsearch_default_wordlist: str = os.getenv(
        "DIRSEARCH_DEFAULT_WORDLIST"
    ) or "/usr/share/wordlists/dirsearch/db/dicc.txt"
    seclists_dir: str = os.getenv(
        "SECLISTS_DIR", os.path.join(os.path.expanduser("~"), "SecLists")
    )

    # Percorso della libreria delle tecniche (default: accanto a questo file).
    techniques_path: str = os.getenv("TECHNIQUES_PATH") or str(
        Path(__file__).resolve().parent / "techniques.yaml"
    )

    llm_tools_model: str = os.getenv("LLM_TOOLS_MODEL", os.getenv("LLM_MODEL", "gpt-oss:20b-16k"))
    llm_tools_timeout_seconds: int = int(
        os.getenv("LLM_TOOLS_REQUEST_TIMEOUT_SECONDS", os.getenv("LLM_REQUEST_TIMEOUT_SECONDS", "1200"))
    )
    llm_tools_num_ctx: int = int(
        os.getenv("LLM_TOOLS_NUM_CTX") or os.getenv("LLM_NUM_CTX") or "16384"
    )

    llm_analysis_model: str = os.getenv("LLM_ANALYSIS_MODEL", os.getenv("LLM_MODEL", "gpt-oss:20b-16k"))
    llm_analysis_timeout_seconds: int = int(
        os.getenv("LLM_ANALYSIS_REQUEST_TIMEOUT_SECONDS", os.getenv("LLM_REQUEST_TIMEOUT_SECONDS", "2200"))
    )
    llm_analysis_num_ctx: int = int(
        os.getenv("LLM_ANALYSIS_NUM_CTX") or os.getenv("LLM_NUM_CTX") or "16384"
    )
    analysis_max_iterations: int = int(os.getenv("ANALYSIS_MAX_ITERATIONS", "32"))

    llm_js_analysis_model: str = os.getenv("LLM_JS_ANALYSIS_MODEL", os.getenv("LLM_MODEL", "gpt-oss:20b-16k"))
    llm_js_analysis_timeout_seconds: int = int(
        os.getenv("LLM_JS_ANALYSIS_REQUEST_TIMEOUT_SECONDS", os.getenv("LLM_REQUEST_TIMEOUT_SECONDS", "15000"))
    )
    llm_js_analysis_num_ctx: int = int(
        os.getenv("LLM_JS_ANALYSIS_NUM_CTX") or os.getenv("LLM_NUM_CTX") or "16384"
    )
    js_analysis_max_iterations: int = int(os.getenv("JS_ANALYSIS_MAX_ITERATIONS", "30"))
    js_chunk_max_chars: int = int(os.getenv("JS_CHUNK_MAX_CHARS", "9000"))
    js_chunk_overlap_chars: int = int(os.getenv("JS_CHUNK_OVERLAP_CHARS", "300"))
    js_analysis_signal_patterns: tuple = (
        ("dangerous_sink", r"dangerouslySetInnerHTML|innerHTML\s*=|document\.write\("),
        ("prototype_pollution", r"__proto__|prototype\["),
        ("crypto_weak", r"Math\.random\(\)"),
        ("hardcoded_endpoint", r"https?://[A-Za-z0-9._\-]+"),
        ("storage_access", r"sessionStorage|localStorage|document\.cookie"),
        ("cors_policy", r"withCredentials\s*=\s*true"),
        ("postmessage", r"postMessage\(|addEventListener\(\s*[\"']message[\"']"),
    )
    js_analysis_max_nodes_per_report: int = int(
        os.getenv("JS_ANALYSIS_MAX_NODES_PER_REPORT", "5")
    )

    llm_hunt_model: str = HUNT_MODEL
    llm_hunt_timeout_seconds: int = int(
        os.getenv("LLM_HUNT_REQUEST_TIMEOUT_SECONDS", os.getenv("LLM_REQUEST_TIMEOUT_SECONDS", "22000"))
    )
    llm_hunt_num_ctx: int = int(
        # FIX (famiglia di bug "hunt che non esegue nessuna azione", poi
        os.getenv("LLM_HUNT_NUM_CTX") or "24576"
    )
    hunt_checkpoint_every_iterations: int = int(os.getenv("HUNT_CHECKPOINT_EVERY_ITERATIONS", "5"))
    hunt_max_iterations_per_segment: int = int(os.getenv("HUNT_MAX_ITERATIONS_PER_SEGMENT", "20"))
    hunt_batch_max_targets: int = int(os.getenv("HUNT_BATCH_MAX_TARGETS", "8"))
    hunt_priority_reminder_every_iterations: int = int(
        os.getenv("HUNT_PRIORITY_REMINDER_EVERY_ITERATIONS", "3")
    )
    hunt_pending_analysis_batch_size: int = int(
        os.getenv("HUNT_PENDING_ANALYSIS_BATCH_SIZE", "3")
    )

    hunt_tool_result_max_chars: int = int(
        os.getenv("HUNT_TOOL_RESULT_MAX_CHARS", "4000")
    )
    llm_context_compressed_result_max_chars: int = int(
        os.getenv("LLM_CONTEXT_COMPRESSED_RESULT_MAX_CHARS", "2000")
    )
    hunt_soft_compress_ratio: float = float(os.getenv("HUNT_SOFT_COMPRESS_RATIO", "0.65"))
    hunt_checkpoint_token_threshold: int = int(
        os.getenv("HUNT_CHECKPOINT_TOKEN_THRESHOLD", "6000")
    )

    max_concurrent_hunts: int = int(os.getenv("MAX_CONCURRENT_HUNTS", "3"))

    max_concurrent_hunt_llm_turns: int = int(
        os.getenv("MAX_CONCURRENT_HUNT_LLM_TURNS", "1")
    )

    llm_ops_analysis_model: str = os.getenv("LLM_OPS_ANALYSIS_MODEL", "gpt-oss:20b-16k")
    llm_ops_analysis_timeout_seconds: int = int(
        os.getenv("LLM_OPS_ANALYSIS_REQUEST_TIMEOUT_SECONDS", "2200")
    )
    llm_ops_analysis_num_ctx: int = int(
        os.getenv("LLM_OPS_ANALYSIS_NUM_CTX") or os.getenv("LLM_NUM_CTX") or "16384"
    )
    ops_analysis_max_iterations: int = int(os.getenv("OPS_ANALYSIS_MAX_ITERATIONS", "4"))

    llm_payload_model: str = os.getenv("LLM_PAYLOAD_MODEL", os.getenv("LLM_MODEL", "gpt-oss:20b-16k"))
    llm_payload_timeout_seconds: int = int(
        os.getenv("LLM_PAYLOAD_REQUEST_TIMEOUT_SECONDS", os.getenv("LLM_REQUEST_TIMEOUT_SECONDS", "120"))
    )
    llm_payload_num_ctx: int = int(
        os.getenv("LLM_PAYLOAD_NUM_CTX") or os.getenv("LLM_NUM_CTX") or "8192"
    )
    llm_payload_temperature: float = float(os.getenv("LLM_PAYLOAD_TEMPERATURE", "0.0"))

    llm_curation_model: str = CURATION_MODEL
    llm_curation_timeout_seconds: int = int(
        os.getenv("LLM_CURATION_REQUEST_TIMEOUT_SECONDS", "25000")
    )
    llm_curation_num_ctx: int = int(
        os.getenv("LLM_CURATION_NUM_CTX") or os.getenv("LLM_NUM_CTX") or "16384"
    )

    llm_fast_capture_model: str = FAST_CAPTURE_MODEL
    llm_fast_capture_timeout_seconds: int = int(
        os.getenv("LLM_FAST_CAPTURE_REQUEST_TIMEOUT_SECONDS", "900")
    )
    llm_fast_capture_num_ctx: int = int(
        os.getenv("LLM_FAST_CAPTURE_NUM_CTX") or os.getenv("LLM_NUM_CTX") or "8192"
    )
    fast_capture_analysis_max_iterations: int = int(
        os.getenv("FAST_CAPTURE_ANALYSIS_MAX_ITERATIONS", "4")
    )
    fast_capture_analysis_max_chars: int = int(
        os.getenv("FAST_CAPTURE_ANALYSIS_MAX_CHARS", "20000")
    )
    fast_capture_max_retries: int = int(os.getenv("FAST_CAPTURE_MAX_RETRIES", "5"))
    fast_capture_agent_poll_interval_seconds: float = float(
        os.getenv("FAST_CAPTURE_AGENT_POLL_INTERVAL_SECONDS", "5.0")
    )

    llm_verdict_model: str = os.getenv("LLM_VERDICT_MODEL", "gpt-oss:20b-16k")
    llm_verdict_timeout_seconds: int = int(
        os.getenv("LLM_VERDICT_REQUEST_TIMEOUT_SECONDS", "600")
    )
    llm_verdict_num_ctx: int = int(
        os.getenv("LLM_VERDICT_NUM_CTX") or os.getenv("LLM_NUM_CTX") or "4096"
    )
    # (512) lascia spazio al reasoning del modello ma impedisce a una
    # fail-closed di llm_client su finish_reason=="length" resta
    llm_verdict_num_predict: int = int(
        os.getenv("LLM_VERDICT_NUM_PREDICT", "512")
    )
    llm_verdict_temperature: float = float(os.getenv("LLM_VERDICT_TEMPERATURE", "0.0"))
    verdict_raw_output_max_chars: int = int(
        os.getenv("VERDICT_RAW_OUTPUT_MAX_CHARS", "6000")
    )
    verdict_max_retries: int = int(os.getenv("VERDICT_MAX_RETRIES", "1"))
    micro_judge_max_retries: int | None = _int_or_none("MICRO_JUDGE_MAX_RETRIES")

    llm_micro_judge_model: str = os.getenv("LLM_MICRO_JUDGE_MODEL", "qwen2.5:1.5b")
    llm_micro_judge_timeout_seconds: int = int(
        os.getenv("LLM_MICRO_JUDGE_REQUEST_TIMEOUT_SECONDS", "600")
    )
    llm_micro_judge_num_ctx: int = int(
        os.getenv("LLM_MICRO_JUDGE_NUM_CTX") or os.getenv("LLM_NUM_CTX") or "4096"
    )
    llm_micro_judge_temperature: float = float(os.getenv("LLM_MICRO_JUDGE_TEMPERATURE", "0.0"))
    judge_pool_workers: int = int(os.getenv("JUDGE_POOL_WORKERS", "3"))
    judge_phase_mutex_enabled: bool = os.getenv(
        "JUDGE_PHASE_MUTEX_ENABLED", "1"
    ).strip().lower() in ("1", "true", "yes", "on")

    micro_judge_escalation_threshold: float = float(
        os.getenv("MICRO_JUDGE_ESCALATION_THRESHOLD", "0.67")
    )
    micro_judge_ensemble_temperature: float = float(
        os.getenv("MICRO_JUDGE_ENSEMBLE_TEMPERATURE", "0.3")
    )

    verdict_ensemble_n: int = int(os.getenv("VERDICT_ENSEMBLE_N", "1"))

    triage_recon_enabled: bool = os.getenv("TRIAGE_RECON_ENABLED", "0").strip().lower() in (
        "1",
        "true",
        "yes",
        "on",
    )
    triage_recon_max_output_chars: int = int(
        os.getenv("TRIAGE_RECON_MAX_OUTPUT_CHARS", "6000")
    )
    triage_recon_max_signals: int = int(os.getenv("TRIAGE_RECON_MAX_SIGNALS", "40"))

    dump_signals_enabled: bool = os.getenv("DUMP_SIGNALS_ENABLED", "0").strip().lower() in (
        "1",
        "true",
        "yes",
        "on",
    )
    dump_signals_max_items: int = int(os.getenv("DUMP_SIGNALS_MAX_ITEMS", "20"))
    dump_signals_max_input_chars: int = int(
        os.getenv("DUMP_SIGNALS_MAX_INPUT_CHARS", "6000")
    )
    dump_signals_max_signals: int = int(os.getenv("DUMP_SIGNALS_MAX_SIGNALS", "40"))

    tool_result_max_chars: int = int(os.getenv("TOOL_RESULT_MAX_CHARS", "40000"))

    health_check_timeout_seconds: float = float(
        os.getenv("HEALTH_CHECK_TIMEOUT_SECONDS", "3.0")
    )

    backend_host: str = os.getenv("BACKEND_HOST", "0.0.0.0")
    backend_port: int = int(os.getenv("BACKEND_PORT", "8089"))
    chat_turn_timeout_seconds: int = int(os.getenv("CHAT_TURN_TIMEOUT_SECONDS", "90"))

    upload_dir: str = os.getenv("UPLOAD_DIR") or os.path.join(
        os.path.dirname(__file__), "storage", "uploads"
    )
    db_path: str = os.getenv("DB_PATH") or os.path.join(
        os.path.dirname(__file__), "storage", "assistant.db"
    )
    event_log_path: str = os.getenv("EVENT_LOG_PATH") or os.path.join(
        os.path.dirname(__file__), "storage", "event_log.jsonl"
    )

    fast_capture_dir: str = os.getenv("FAST_CAPTURE_DIR") or os.path.join(
        os.path.dirname(__file__), "storage", "fast_capture"
    )
    fast_capture_poll_interval_seconds: float = float(
        os.getenv("FAST_CAPTURE_POLL_INTERVAL_SECONDS", "5.0")
    )
    fast_capture_quiet_seconds: float = float(
        os.getenv("FAST_CAPTURE_QUIET_SECONDS", "2.0")
    )
    fast_capture_max_file_bytes: int = int(
        os.getenv("FAST_CAPTURE_MAX_FILE_BYTES", str(2_000_000))
    )
    fast_capture_operator_home: str = os.getenv("FAST_CAPTURE_OPERATOR_HOME", "")

    gated_categories: tuple = _csv("GATED_CATEGORIES", "recon,offensive")

    tool_timeout_seconds: int = int(os.getenv("TOOL_TIMEOUT_SECONDS", "2000"))

    # Impostabile a "0" solo per debug locale consapevole.
    scope_enforcement_enabled: bool = os.getenv("SCOPE_ENFORCEMENT_ENABLED", "1") != "0"

    # Pipeline YAML: limite di esecuzioni concorrenti, attesa per uno slot,
    # timeout delle approvazioni e profondità massima delle sotto-pipeline.
    pipelines_max_concurrent: int = int(os.getenv("PIPELINES_MAX_CONCURRENT", "2"))
    pipeline_run_queue_timeout_seconds: float = float(
        os.getenv("PIPELINE_RUN_QUEUE_TIMEOUT_SECONDS", "0")
    )
    pipeline_approval_timeout_seconds: float = float(
        os.getenv("PIPELINE_APPROVAL_TIMEOUT_SECONDS", "3600")
    )
    pipeline_max_subpipeline_depth: int = int(
        os.getenv("PIPELINE_MAX_SUBPIPELINE_DEPTH", "8")
    )

    rate_limit_max_calls: int = int(os.getenv("RATE_LIMIT_MAX_CALLS", "3"))
    rate_limit_window_seconds: int = int(os.getenv("RATE_LIMIT_WINDOW_SECONDS", "120"))
    max_concurrent_chain_executions: int = int(
        os.getenv("MAX_CONCURRENT_CHAIN_EXECUTIONS", "2")
    )
    # quel metodo): un giro che riesce a claimare almeno una Chain non
    chain_worker_poll_interval_seconds: float = float(
        os.getenv("CHAIN_WORKER_POLL_INTERVAL_SECONDS", "3.0")
    )
    rate_limited_tools: tuple = _csv(
        "RATE_LIMITED_TOOLS",
        "run_port_scan,run_naabu,run_httpx_probe,run_dirsearch,"
        "run_kiterunner_scan,run_katana,run_netcat_probe,send_crafted_request,"
        "diff_requests,run_waymore,run_gau,run_bbot,run_whatweb,run_wpscan",
    )


    chain_impact_weights: dict = field(
        default_factory=lambda: {
            "rce": 5.0,
            "command_injection": 5.0,
            "deserialize_untrusted": 5.0,
            "auth_bypass": 4.5,
            "credential_leak": 4.5,
            "priv_esc": 4.5,
            "sqli_error": 4.0,
            "sqli_boolean": 4.0,
            "xxe": 4.0,
            "ssrf": 4.0,
            "path_traversal": 4.0,
            "file_write": 4.0,
            "jwt_forge": 4.0,
            "idor": 3.5,
            "file_read": 3.5,
            "race_condition": 3.0,
            "xss_stored": 3.0,
            "cors_misconfig": 2.0,
            "open_redirect": 1.5,
            "info_disclosure": 1.0,
        }
    )
    chain_scoring_weight_impact: float = float(os.getenv("CHAIN_SCORING_WEIGHT_IMPACT", "0.8"))
    chain_scoring_weight_confidence: float = float(
        os.getenv("CHAIN_SCORING_WEIGHT_CONFIDENCE", "0.2")
    )
    chain_scoring_confidence_mean_weight: float = float(
        os.getenv("CHAIN_SCORING_CONFIDENCE_MEAN_WEIGHT", "0.5")
    )
    chain_scoring_confidence_min_weight: float = float(
        os.getenv("CHAIN_SCORING_CONFIDENCE_MIN_WEIGHT", "0.5")
    )
    # rampa continua - sotto poche ore la superficie e' quasi certamente
    chain_scoring_staleness_thresholds_hours: tuple = _csv_floats(
        "CHAIN_SCORING_STALENESS_THRESHOLDS_HOURS", "6.0,24.0,72.0,168.0"
    )
    chain_scoring_staleness_penalties: tuple = _csv_floats(
        "CHAIN_SCORING_STALENESS_PENALTIES", "0.05,0.15,0.3,0.5"
    )
    # aggiunge superficie di fallimento nell'esecuzione reale (piu' punti in
    chain_scoring_length_penalty_per_edge: float = float(
        os.getenv("CHAIN_SCORING_LENGTH_PENALTY_PER_EDGE", "0.0")
    )
    chain_scoring_weight_historical: float = float(
        os.getenv("CHAIN_SCORING_WEIGHT_HISTORICAL", "0.1")
    )
    chain_scoring_historical_prior_strength: float = float(
        os.getenv("CHAIN_SCORING_HISTORICAL_PRIOR_STRENGTH", "10.0")
    )

    planner_min_chain_score: float = float(os.getenv("PLANNER_MIN_CHAIN_SCORE", "0.3"))
    planner_recompute_every_n_nodes: int = int(os.getenv("PLANNER_RECOMPUTE_EVERY_N_NODES", "5"))
    planner_recompute_every_minutes: float = float(
        os.getenv("PLANNER_RECOMPUTE_EVERY_MINUTES", "10.0")
    )

    # self-hosted e controllato dall'OPERATORE (dominio/sottodominio DNS
    # inviare la richiesta, con failure_reason "out_of_band_channel_unreachable"
    oob_callback_domain: str = os.getenv("OOB_CALLBACK_DOMAIN", "")
    oob_callback_scheme: str = os.getenv("OOB_CALLBACK_SCHEME", "http")
    oob_callback_health_path: str = os.getenv(
        "OOB_CALLBACK_HEALTH_PATH", "/__hackfred_oob_health__"
    )
    oob_callback_health_check_timeout_seconds: float = float(
        os.getenv("OOB_CALLBACK_HEALTH_CHECK_TIMEOUT_SECONDS", "5.0")
    )
    oob_callback_poll_interval_seconds: float = float(
        os.getenv("OOB_CALLBACK_POLL_INTERVAL_SECONDS", "2.0")
    )
    oob_callback_default_wait_seconds: float = float(
        os.getenv("OOB_CALLBACK_DEFAULT_WAIT_SECONDS", "30.0")
    )
    oob_callback_token_secret: str = os.getenv("OOB_CALLBACK_TOKEN_SECRET", "")

    sqlmap_max_risk: int = int(os.getenv("SQLMAP_MAX_RISK", "1"))
    sqlmap_max_level: int = int(os.getenv("SQLMAP_MAX_LEVEL", "3"))
    sqlmap_max_threads: int = int(os.getenv("SQLMAP_MAX_THREADS", "3"))
    nuclei_max_rate_limit: int = int(os.getenv("NUCLEI_MAX_RATE_LIMIT", "20"))
    nuclei_max_concurrency: int = int(os.getenv("NUCLEI_MAX_CONCURRENCY", "5"))

    default_user_agent: str = os.getenv("DEFAULT_USER_AGENT") or (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
        "(KHTML, like Gecko) Chrome/141.0.0.0 Safari/537.36"
    )

    default_extra_headers: dict = field(
        default_factory=lambda: {
            "Accept": (
                "text/html,application/xhtml+xml,application/xml;q=0.9,"
                "image/avif,image/webp,image/apng,*/*;q=0.8,"
                "application/signed-exchange;v=b3;q=0.7"
            ),
            "Accept-Language": "it-IT,it;q=0.9,en-US;q=0.8,en;q=0.7",
            "Accept-Encoding": "gzip, deflate, br, zstd",
            "Sec-CH-UA": (
                '"Chromium";v="141", "Not=A?Brand";v="24", "Google Chrome";v="141"'
            ),
            "Sec-CH-UA-Mobile": "?0",
            "Sec-CH-UA-Platform": '"Windows"',
            "Sec-Fetch-Dest": "document",
            "Sec-Fetch-Mode": "navigate",
            "Sec-Fetch-Site": "none",
            "Sec-Fetch-User": "?1",
            "Upgrade-Insecure-Requests": "1",
        }
    )

    # --- PROMPT SC (PARTE 2): iniezione trasversale delle identità note ---
    identity_injection_enabled: bool = os.getenv("IDENTITY_INJECTION_ENABLED", "1") != "0"

    compact_body_max_chars: int = int(os.getenv("COMPACT_BODY_MAX_CHARS", "2000"))

    browser_tool_screenshot_dir: str = os.getenv(
        "BROWSER_TOOL_SCREENSHOT_DIR"
    ) or os.path.join(os.path.dirname(__file__), "storage", "browser_screenshots")
    browser_tool_screenshot_interval_seconds: float = float(
        os.getenv("BROWSER_TOOL_SCREENSHOT_INTERVAL_SECONDS", "5.0")
    )
    browser_tool_action_timeout_seconds: float = float(
        os.getenv("BROWSER_TOOL_ACTION_TIMEOUT_SECONDS", "10.0")
    )
    browser_tool_max_actions: int = int(os.getenv("BROWSER_TOOL_MAX_ACTIONS", "25"))

    tool_sandbox_memory_max: str = os.getenv("TOOL_SANDBOX_MEMORY_MAX", "2G")
    tool_backed_hop_timeout_seconds: int = int(
        os.getenv("TOOL_BACKED_HOP_TIMEOUT_SECONDS", "600")
    )
    tool_backed_hop_kill_poll_seconds: float = float(
        os.getenv("TOOL_BACKED_HOP_KILL_POLL_SECONDS", "2.0")
    )


    # reasoning (qwen3 in thinking) i token di ragionamento CONTEGGIANO
    # fail-closed ogni risposta con finish_reason=="length"
    llm_tools_num_predict: int | None = _int_or_none("LLM_TOOLS_NUM_PREDICT")
    llm_analysis_num_predict: int | None = _int_or_none("LLM_ANALYSIS_NUM_PREDICT")
    llm_js_analysis_num_predict: int | None = _int_or_none("LLM_JS_ANALYSIS_NUM_PREDICT")
    llm_ops_analysis_num_predict: int | None = _int_or_none("LLM_OPS_ANALYSIS_NUM_PREDICT")
    llm_hunt_num_predict: int | None = _int_or_none("LLM_HUNT_NUM_PREDICT")
    llm_payload_num_predict: int | None = _int_or_none("LLM_PAYLOAD_NUM_PREDICT")
    llm_curation_num_predict: int | None = _int_or_none("LLM_CURATION_NUM_PREDICT")
    llm_fast_capture_num_predict: int | None = _int_or_none("LLM_FAST_CAPTURE_NUM_PREDICT")
    llm_micro_judge_num_predict: int | None = _int_or_none("LLM_MICRO_JUDGE_NUM_PREDICT")
    # finish_reason=="length" prima di propagare LLMOutputTruncatedError
    llm_output_truncated_max_retries: int = int(
        os.getenv("LLM_OUTPUT_TRUNCATED_MAX_RETRIES", "2")
    )

    llm_curation_disable_thinking: bool = (
        os.getenv("LLM_CURATION_DISABLE_THINKING", "1") != "0"
    )
    technique_curation_max_generation_attempts: int = int(
        os.getenv("TECHNIQUE_CURATION_MAX_GENERATION_ATTEMPTS", "3")
    )

    js_analysis_early_exit_iterations: int = int(
        os.getenv("JS_ANALYSIS_EARLY_EXIT_ITERATIONS", "3")
    )
    js_analysis_sliding_window_k: int = int(
        os.getenv("JS_ANALYSIS_SLIDING_WINDOW_K", "3")
    )
    ops_analysis_batch_size: int = int(os.getenv("OPS_ANALYSIS_BATCH_SIZE", "4"))
    ops_analysis_batch_max_result_chars: int = int(
        os.getenv("OPS_ANALYSIS_BATCH_MAX_RESULT_CHARS", "4000")
    )

    # ON di default: se target_hint (dopo la sostituzione dei placeholder)
    # è un URL http(s) concreto sullo stesso host del nodo e il metodo è
    # concreto, il payload viene costruito in codice senza chiamata LLM.
    # Restano comunque obbligatorie la validazione di sintassi/scope e i
    # payload_constraints della tecnica. Metti "0" per forzare sempre
    # l'assemblaggio LLM (comportamento storico).
    payload_deterministic_fast_path: bool = (
        os.getenv("PAYLOAD_DETERMINISTIC_FAST_PATH", "1") == "1"
    )
    payload_validation_max_attempts: int = int(
        os.getenv("PAYLOAD_VALIDATION_MAX_ATTEMPTS", "3")
    )
    # codice rigetta l'istanza non conforme (metodo diverso da quello
    # payload_instantiation_rejected già esistente (level + reason):
    payload_instantiation_judge_enabled: bool = (
        os.getenv("PAYLOAD_INSTANTIATION_JUDGE_ENABLED", "0")
        .strip()
        .lower()
        in ("1", "true", "yes", "on")
    )

    sintesi_checkpoint_enabled: bool = (
        os.getenv("SINTESI_CHECKPOINT_ENABLED", "0")
        .strip()
        .lower()
        in ("1", "true", "yes", "on")
    )
    sintesi_checkpoint_max_input_chars: int = int(
        os.getenv("SINTESI_CHECKPOINT_MAX_INPUT_CHARS", "6000")
    )
    sintesi_checkpoint_max_events: int = int(
        os.getenv("SINTESI_CHECKPOINT_MAX_EVENTS", "60")
    )
    sintesi_checkpoint_max_facts: int = int(
        os.getenv("SINTESI_CHECKPOINT_MAX_FACTS", "30")
    )

    deterministic_proposals_enabled: bool = (
        os.getenv("DETERMINISTIC_PROPOSALS_ENABLED", "0")
        .strip()
        .lower()
        in ("1", "true", "yes", "on")
    )
    deterministic_proposals_ensemble_n: int = int(
        os.getenv("DETERMINISTIC_PROPOSALS_ENSEMBLE_N", "3")
    )
    deterministic_proposals_top_k: int = int(
        os.getenv("DETERMINISTIC_PROPOSALS_TOP_K", "5")
    )
    deterministic_proposals_max_nodes: int = int(
        os.getenv("DETERMINISTIC_PROPOSALS_MAX_NODES", "8")
    )
    deterministic_proposals_max_techniques_per_node: int = int(
        os.getenv("DETERMINISTIC_PROPOSALS_MAX_TECHNIQUES_PER_NODE", "2")
    )

    proposal_review_enabled: bool = (
        os.getenv("PROPOSAL_REVIEW_ENABLED", "0")
        .strip()
        .lower()
        in ("1", "true", "yes", "on")
    )
    proposal_review_max_llm_calls: int = int(
        os.getenv("PROPOSAL_REVIEW_MAX_LLM_CALLS", "3")
    )

    llm_structured_output_mode: str = os.getenv(
        "LLM_STRUCTURED_OUTPUT_MODE", "json_object"
    ).strip().lower()

    attempt_memory_enabled: bool = (
        os.getenv("ATTEMPT_MEMORY_ENABLED", "1").strip().lower()
        in ("1", "true", "yes", "on")
    )

    coverage_scoring_stack_prior_weight: float = float(
        os.getenv("COVERAGE_SCORING_STACK_PRIOR_WEIGHT", "0.4")
    )

    technique_library_strict: bool = (
        os.getenv("TECHNIQUE_LIBRARY_STRICT", "0").strip().lower()
        in ("1", "true", "yes", "on")
    )
    technique_diversity_lambda: float = float(
        os.getenv("TECHNIQUE_DIVERSITY_LAMBDA", "0.25")
    )
    technique_auto_quarantine_enabled: bool = (
        os.getenv("TECHNIQUE_AUTO_QUARANTINE_ENABLED", "1").strip().lower()
        in ("1", "true", "yes", "on")
    )
    technique_auto_quarantine_curated: bool = (
        os.getenv("TECHNIQUE_AUTO_QUARANTINE_CURATED", "0").strip().lower()
        in ("1", "true", "yes", "on")
    )
    technique_auto_quarantine_min_attempts: int = int(
        os.getenv("TECHNIQUE_AUTO_QUARANTINE_MIN_ATTEMPTS", "8")
    )
    technique_auto_quarantine_success_rate: float = float(
        os.getenv("TECHNIQUE_AUTO_QUARANTINE_SUCCESS_RATE", "0.10")
    )
    technique_auto_quarantine_max_consecutive_failures: int = int(
        os.getenv("TECHNIQUE_AUTO_QUARANTINE_MAX_CONSECUTIVE_FAILURES", "12")
    )
    technique_health_prior_strength: float = float(
        os.getenv("TECHNIQUE_HEALTH_PRIOR_STRENGTH", "10.0")
    )
    technique_health_neutral_rate: float = float(
        os.getenv("TECHNIQUE_HEALTH_NEUTRAL_RATE", "0.5")
    )
    technique_health_untested: float = float(
        os.getenv("TECHNIQUE_HEALTH_UNTESTED", "0.75")
    )
    technique_health_quarantine: float = float(
        os.getenv("TECHNIQUE_HEALTH_QUARANTINE", "0.20")
    )
    technique_health_deprecated: float = float(
        os.getenv("TECHNIQUE_HEALTH_DEPRECATED", "0.0")
    )
    technique_health_tested_floor: float = float(
        os.getenv("TECHNIQUE_HEALTH_TESTED_FLOOR", "0.50")
    )
    technique_health_tested_ceiling: float = float(
        os.getenv("TECHNIQUE_HEALTH_TESTED_CEILING", "1.00")
    )
    coverage_scoring_weight_success: float = float(
        os.getenv("COVERAGE_SCORING_WEIGHT_SUCCESS", "0.30")
    )
    coverage_scoring_weight_risk: float = float(
        os.getenv("COVERAGE_SCORING_WEIGHT_RISK", "0.20")
    )
    coverage_scoring_weight_cost: float = float(
        os.getenv("COVERAGE_SCORING_WEIGHT_COST", "0.10")
    )
    coverage_scoring_weight_never_tried: float = float(
        os.getenv("COVERAGE_SCORING_WEIGHT_NEVER_TRIED", "0.20")
    )
    coverage_scoring_weight_specificity: float = float(
        os.getenv("COVERAGE_SCORING_WEIGHT_SPECIFICITY", "0.10")
    )
    coverage_scoring_weight_health: float = float(
        os.getenv("COVERAGE_SCORING_WEIGHT_HEALTH", "0.05")
    )
    coverage_scoring_weight_confidence: float = float(
        os.getenv("COVERAGE_SCORING_WEIGHT_CONFIDENCE", "0.05")
    )

    signal_min_confidence: int = int(os.getenv("SIGNAL_MIN_CONFIDENCE", "2"))
    probe_enabled: bool = (
        os.getenv("PROBES_ENABLED", "0").strip().lower() in ("1", "true", "yes", "on")
    )
    probe_rate_limit_seconds: float = float(
        os.getenv("PROBE_RATE_LIMIT_SECONDS", "1.0")
    )
    orphan_targets: tuple = tuple(
        x.strip()
        for x in os.getenv(
            "ORPHAN_TARGETS",
            "nosql_injection,oauth_misconfig,session_fixation,rce-as-source",
        ).split(",")
        if x.strip()
    )
    chain_bridge_bonus: float = float(os.getenv("CHAIN_BRIDGE_BONUS", "0.15"))

    operator_feedback_deny_threshold: int = int(
        os.getenv("OPERATOR_FEEDBACK_DENY_THRESHOLD", "3")
    )

    escalation_enabled: bool = (
        os.getenv("ESCALATION_ENABLED", "0").strip().lower()
        in ("1", "true", "yes", "on")
    )
    escalation_model: str = os.getenv("ESCALATION_MODEL", "qwen3.6:35b-a3b")
    escalation_base_url: str = os.getenv("ESCALATION_BASE_URL", "")
    escalation_api_key: str = os.getenv("ESCALATION_API_KEY", "")
    escalation_timeout_seconds: int = int(os.getenv("ESCALATION_TIMEOUT_SECONDS", "600"))
    escalation_num_ctx: int = int(os.getenv("ESCALATION_NUM_CTX", "8192"))
    escalation_num_predict: int = int(os.getenv("ESCALATION_NUM_PREDICT", "1536"))
    escalation_temperature: float = float(os.getenv("ESCALATION_TEMPERATURE", "0.0"))

    sqlmap_timeout_seconds: float = float(
        os.getenv("SQLMAP_TIMEOUT_SECONDS", "900.0")
    )
    nuclei_timeout_seconds: float = float(
        os.getenv("NUCLEI_TIMEOUT_SECONDS", "300.0")
    )


settings = Settings()

_VALID_LLM_PROVIDERS = {"ollama", "llama", "llamacpp", "llama.cpp", "llama-cpp", "openai", "auto"}
if settings.llm_provider.strip().lower() not in _VALID_LLM_PROVIDERS:
    raise RuntimeError(
        "LLM_PROVIDER non valido: ricevuto "
        f"{settings.llm_provider!r}. Valori ammessi: ollama, llama (alias: "
        "llamacpp/llama.cpp), openai, auto."
    )

if not settings.hackfred_password:
    raise RuntimeError(
        "HACKFRED_PASSWORD non impostata. Esporta la variabile d'ambiente con una "
        "password per proteggere l'accesso al backend (richiesta dal form di login "
        "nel frontend) prima di avviare il backend."
    )

if not settings.llm_api_key:
    raise RuntimeError(
        "LLM_API_KEY non impostata. Esporta la variabile d'ambiente con una "
        "chiave valida per il provider puntato da LLM_BASE_URL "
        f"(attualmente: {settings.llm_base_url}) prima di avviare il backend."
    )
