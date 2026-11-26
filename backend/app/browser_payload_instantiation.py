from __future__ import annotations

import logging
from typing import Optional

from .config import settings
from .models import BrowserActionKind, BrowserActionTemplate, CapabilityNode, Technique
from .payload_instantiation import render_payload_template

logger = logging.getLogger("hackfred.browser_payload_instantiation")


_REQUIRED_TEMPLATE_FIELDS: dict[BrowserActionKind, tuple[str, ...]] = {
    BrowserActionKind.NAVIGATE: ("url_template",),
    BrowserActionKind.CLICK: ("selector_template",),
    BrowserActionKind.FILL: ("selector_template", "value_template"),
    BrowserActionKind.WAIT_FOR_SELECTOR: ("selector_template",),
    BrowserActionKind.SUBMIT: ("selector_template",),
}

_OUTPUT_FIELD_NAME: dict[str, str] = {
    "url_template": "url",
    "selector_template": "selector",
    "value_template": "value",
}

_TEMPLATE_FIELDS: tuple[str, ...] = ("url_template", "selector_template", "value_template")


def _instantiate_action(action_tpl: BrowserActionTemplate, source_node: CapabilityNode) -> Optional[dict]:
    required = _REQUIRED_TEMPLATE_FIELDS[action_tpl.action]

    out: dict = {"action": action_tpl.action.value}
    for template_field in _TEMPLATE_FIELDS:
        raw = getattr(action_tpl, template_field)
        if not raw:
            if template_field in required:
                logger.info(
                    "instantiate_browser_invocation: campo '%s' mancante per "
                    "l'azione '%s' (nodo %s), hop non instanziabile",
                    template_field, action_tpl.action.value, source_node.id,
                )
                return None
            continue

        resolved = render_payload_template(raw, source_node)
        if resolved is None:
            logger.info(
                "instantiate_browser_invocation: '%s' non risolvibile sul "
                "nodo %s per l'azione '%s', hop non instanziabile",
                template_field, source_node.id, action_tpl.action.value,
            )
            return None
        out[_OUTPUT_FIELD_NAME[template_field]] = resolved

    missing = [f for f in required if _OUTPUT_FIELD_NAME[f] not in out]
    if missing:
        logger.warning(
            "instantiate_browser_invocation: campi obbligatori mancanti %s "
            "per l'azione '%s' dopo instantiation, hop non instanziabile",
            missing, action_tpl.action.value,
        )
        return None

    timeout = action_tpl.timeout_seconds
    if not (0 < timeout <= settings.browser_tool_action_timeout_seconds):
        logger.warning(
            "instantiate_browser_invocation: timeout_seconds %s fuori range "
            "(0, %s] per l'azione '%s', hop non instanziabile",
            timeout, settings.browser_tool_action_timeout_seconds, action_tpl.action.value,
        )
        return None
    out["timeout_seconds"] = timeout

    return out


def instantiate_browser_invocation(technique: Technique, source_node: CapabilityNode) -> Optional[dict]:
    if technique.execution_kind != "browser" or technique.browser_invocation is None:
        logger.warning(
            "instantiate_browser_invocation: chiamata su una Technique non "
            "browser-backed (id=%s, execution_kind=%s) - errore del chiamante",
            technique.id, technique.execution_kind,
        )
        return None

    inv = technique.browser_invocation

    if inv.target_param == "target":
        target_url = source_node.target
    else:
        target_url = source_node.params.get(inv.target_param)
    if not (target_url or "").strip():
        logger.info(
            "instantiate_browser_invocation: target_param '%s' non "
            "risolvibile sul nodo %s (tecnica %s), hop non instanziabile",
            inv.target_param, source_node.id, technique.id,
        )
        return None

    if len(inv.actions) > settings.browser_tool_max_actions:
        logger.warning(
            "instantiate_browser_invocation: troppe azioni dichiarate "
            "(%d > %d) per la tecnica %s, hop non instanziabile",
            len(inv.actions), settings.browser_tool_max_actions, technique.id,
        )
        return None

    actions: list[dict] = []
    for action_tpl in inv.actions:
        instantiated = _instantiate_action(action_tpl, source_node)
        if instantiated is None:
            return None
        actions.append(instantiated)

    return {"url": target_url, "actions": actions}
