// (usata lì per raggruppare le tab verticali della tab "Hack"). I nomi sono

export type ToolCategory = "recon" | "offensive";

export const MANUAL_SCAN_CATEGORY: Record<string, ToolCategory> = {
  subdomain_enum: "recon",
  assetfinder: "recon",
  amass_enum: "recon",
  theharvester: "recon",
  gau: "recon",
  waymore: "recon",
  dig: "recon",
  whatweb: "recon",
  httpx_probe: "recon",
  bbot: "recon",
  port_scan: "offensive",
  naabu: "offensive",
  katana: "offensive",
  dirsearch: "offensive",
  netcat_probe: "offensive",
  enum4linux: "offensive",
  wpscan: "offensive",
  kiterunner_scan: "offensive",
  secret_scan: "offensive",
  dnsx: "recon",
  massdns: "recon",
  puredns: "recon",
  dnsrecon: "recon",
  asnmap: "recon",
  uncover: "recon",
  subjs: "recon",
  linkfinder: "recon",
  github_subdomains: "recon",
  cloud_enum: "recon",
  fav_up: "recon",
  gowitness: "offensive",
  testssl: "offensive",
  wafw00f: "offensive",
  arjun: "offensive",
  subjack: "offensive",
  graphw00f: "offensive",
};

export const MANUAL_TOOL_NAMES = Object.keys(MANUAL_SCAN_CATEGORY).sort();

export function toolsByCategory(category: ToolCategory): string[] {
  return MANUAL_TOOL_NAMES.filter((t) => MANUAL_SCAN_CATEGORY[t] === category);
}


export type ScanFieldType = "text" | "textarea" | "checkbox" | "select" | "flagselect" | "number";

export interface ScanField {
  name: string;
  label: string;
  type: ScanFieldType;
  placeholder?: string;
  required?: boolean;
  default?: string | number | boolean;
  options?: string[];
  toList?: boolean;
  toInt?: boolean;
}

export interface ScanTool {
  key: string;
  label: string;
  category: ToolCategory;
  desc: string;
  fields: ScanField[];
}

export const SCAN_CATEGORY_LABEL: Record<ToolCategory, string> = {
  recon: "Recon / passivo",
  offensive: "Offensive / attivo",
};

export const SCAN_TOOLS: ScanTool[] = [
  {
    key: "subdomain_enum", label: "Sottodomini", category: "recon",
    desc: "Subdomain enumeration passiva (subfinder).",
    fields: [
      { name: "domain", label: "Dominio", type: "text", placeholder: "example.com", required: true },
    ],
  },
  {
    key: "assetfinder", label: "Assetfinder", category: "recon",
    desc: "Asset correlati a un dominio da fonti pubbliche passive.",
    fields: [
      { name: "domain", label: "Dominio", type: "text", placeholder: "example.com", required: true },
      { name: "subs_only", label: "Solo sottodomini", type: "checkbox", default: true },
    ],
  },
  {
    key: "amass_enum", label: "Amass", category: "recon",
    desc: "Subdomain enumeration + network mapping (OWASP amass).",
    fields: [
      { name: "domain", label: "Dominio", type: "text", placeholder: "example.com", required: true },
      { name: "mode", label: "Modalità", type: "flagselect", options: ["passive","active","brute"], default: "passive" },
    ],
  },
  {
    key: "theharvester", label: "theHarvester", category: "recon",
    desc: "OSINT (email, subdomain, IP, URL) da fonti pubbliche.",
    fields: [
      { name: "domain", label: "Dominio", type: "text", placeholder: "example.com", required: true },
      { name: "sources", label: "Fonti (comma-sep)", type: "text", placeholder: "crtsh,hackertarget", default: "crtsh", toList: true },
    ],
  },
  {
    key: "gau", label: "GAU", category: "recon",
    desc: "URL note da Wayback / CommonCrawl / OTX / URLScan.",
    fields: [
      { name: "domains", label: "Domini (uno per riga)", type: "textarea", placeholder: "example.com", required: true, toList: true },
      { name: "subs", label: "Includi sottodomini", type: "checkbox" },
    ],
  },
  {
    key: "waymore", label: "Waymore", category: "recon",
    desc: "URL/response discovery da archivi pubblici.",
    fields: [
      { name: "input_target", label: "Target", type: "text", placeholder: "example.com", required: true },
      { name: "mode", label: "Modalità", type: "select", options: ["U","R","B"], default: "U" },
    ],
  },
  {
    key: "dig", label: "DNS (dig)", category: "recon",
    desc: "Query DNS puntuale.",
    fields: [
      { name: "name", label: "Nome / IP", type: "text", placeholder: "example.com", required: true },
      { name: "record_type", label: "Tipo record", type: "select", options: ["A","AAAA","MX","TXT","NS","CNAME","SOA","ANY"], default: "A" },
    ],
  },
  {
    key: "whatweb", label: "WhatWeb", category: "recon",
    desc: "Fingerprinting di tecnologie web (CMS, framework, server).",
    fields: [
      { name: "targets", label: "Target (uno per riga)", type: "textarea", placeholder: "https://example.com", required: true, toList: true },
      { name: "aggression", label: "Aggressività (1-4)", type: "select", options: ["1","2","3","4"], default: "1", toInt: true },
    ],
  },
  {
    key: "httpx_probe", label: "HTTP Probe", category: "recon",
    desc: "Verifica host/URL vivi, status, titolo, tecnologie (httpx).",
    fields: [
      { name: "targets", label: "Target (uno per riga)", type: "textarea", placeholder: "https://example.com", required: true, toList: true },
    ],
  },
  {
    key: "bbot", label: "BBOT", category: "recon",
    desc: "Scan OSINT/recon modulare. Preset 'kitchen-sink' bloccato a monte.",
    fields: [
      { name: "targets", label: "Target (uno per riga)", type: "textarea", placeholder: "example.com", required: true, toList: true },
      { name: "flags", label: "Flag moduli (comma-sep)", type: "text", placeholder: "subdomain-enum", toList: true },
    ],
  },
  {
    key: "port_scan", label: "Port Scan (nmap)", category: "offensive",
    desc: "Scan porte mirato con service detection.",
    fields: [
      { name: "target", label: "Target", type: "text", placeholder: "example.com", required: true },
      { name: "ports", label: "Porte", type: "text", placeholder: "top1000", default: "top1000" },
    ],
  },
  {
    key: "naabu", label: "Naabu", category: "offensive",
    desc: "Port scan veloce SYN/CONNECT.",
    fields: [
      { name: "host", label: "Host", type: "text", placeholder: "example.com", required: true },
      { name: "top_ports", label: "Top ports", type: "select", options: ["100","1000","full"], default: "1000" },
      { name: "scan_type", label: "Tipo scan", type: "select", options: ["s","c"], default: "s" },
    ],
  },
  {
    key: "katana", label: "Katana (crawler)", category: "offensive",
    desc: "Crawling/spidering del target, depth limitata.",
    fields: [
      { name: "url", label: "URL", type: "text", placeholder: "https://example.com", required: true },
      { name: "depth", label: "Depth", type: "number", default: 3, toInt: true },
      { name: "js_crawl", label: "Crawl JS", type: "checkbox" },
    ],
  },
  {
    key: "dirsearch", label: "Dirsearch", category: "offensive",
    desc: "Content discovery mirato su un URL.",
    fields: [
      { name: "url", label: "URL", type: "text", placeholder: "https://example.com", required: true },
      { name: "extensions", label: "Estensioni (comma-sep)", type: "text", placeholder: "php,html,js", toList: true },
    ],
  },
  {
    key: "netcat_probe", label: "Netcat Probe", category: "offensive",
    desc: "Probe puntuale su una singola porta (banner grab).",
    fields: [
      { name: "target", label: "Target", type: "text", placeholder: "example.com", required: true },
      { name: "port", label: "Porta", type: "number", required: true, toInt: true },
      { name: "udp", label: "UDP", type: "checkbox" },
    ],
  },
  {
    key: "enum4linux", label: "Enum4linux", category: "offensive",
    desc: "Enumerazione SMB/NetBIOS/RPC.",
    fields: [
      { name: "target", label: "Target", type: "text", placeholder: "10.0.0.5", required: true },
      { name: "all_simple", label: "Enumerazione base (-a)", type: "checkbox", default: true },
    ],
  },
  {
    key: "wpscan", label: "WPScan", category: "offensive",
    desc: "Enumerazione WordPress. Usare solo se WordPress già rilevato.",
    fields: [
      { name: "url", label: "URL", type: "text", placeholder: "https://example.com", required: true },
      { name: "enumerate", label: "Enumerate (comma-sep)", type: "text", placeholder: "vp,vt,u", toList: true },
    ],
  },
  {
    key: "kiterunner_scan", label: "Kiterunner", category: "offensive",
    desc: "Content discovery contestuale per API (route note).",
    fields: [
      { name: "target", label: "Target", type: "text", placeholder: "https://example.com", required: true },
      { name: "api_wordlist", label: "API wordlist", type: "text", placeholder: "apiroutes-210328:20000" },
    ],
  },
  {
    key: "secret_scan", label: "Secret Scan", category: "offensive",
    desc: "Secret/info-disclosure scan (trufflehog) su path o repo git.",
    fields: [
      { name: "path_or_git_url", label: "Path o URL git", type: "text", placeholder: "https://github.com/org/repo", required: true },
    ],
  },
  {
    key: "dnsx", label: "DNSX", category: "recon",
    desc: "Risoluzione/validazione DNS veloce e massiva.",
    fields: [
      { name: "domain", label: "Dominio", type: "text", placeholder: "example.com" },
      { name: "list_file", label: "List file (path)", type: "text", placeholder: "/data/hosts.txt" },
      { name: "record_types", label: "Record type (comma-sep)", type: "text", placeholder: "a,aaaa,cname,mx,ns,txt", toList: true },
      { name: "resp", label: "Mostra valore risolto", type: "checkbox" },
    ],
  },
  {
    key: "massdns", label: "Massdns", category: "recon",
    desc: "Risoluzione DNS massiva ad alte performance (richiede resolver file).",
    fields: [
      { name: "list_file", label: "List file nomi (path)", type: "text", required: true, placeholder: "/data/names.txt" },
      { name: "resolvers_file", label: "Resolvers file (path)", type: "text", required: true, placeholder: "/data/resolvers.txt" },
      { name: "record_type", label: "Record type", type: "select", options: ["A","AAAA","CNAME","MX","TXT","NS"], default: "A" },
    ],
  },
  {
    key: "puredns", label: "Puredns", category: "recon",
    desc: "Bruteforce/resolve DNS con filtro wildcard automatico (basato su massdns).",
    fields: [
      { name: "mode", label: "Modalità", type: "select", options: ["resolve","bruteforce"], default: "resolve" },
      { name: "target", label: "Target (dominio o list_file)", type: "text", required: true, placeholder: "example.com" },
      { name: "wordlist", label: "Wordlist (path, richiesta per bruteforce)", type: "text", placeholder: "/data/wordlist.txt" },
      { name: "resolvers", label: "Resolvers (path)", type: "text" },
    ],
  },
  {
    key: "dnsrecon", label: "DNSrecon", category: "recon",
    desc: "Enumerazione/recon DNS classica (std, bruteforce, AXFR, zone walking).",
    fields: [
      { name: "domain", label: "Dominio", type: "text", required: true, placeholder: "example.com" },
      { name: "record_type", label: "Tipo (-t)", type: "select", options: ["std","brt","srv","axfr","goo","snoop","tld","zonewalk"], default: "std" },
      { name: "wordlist", label: "Wordlist (per brt, path)", type: "text" },
    ],
  },
  {
    key: "asnmap", label: "ASNmap", category: "recon",
    desc: "Mappa ASN/organizzazione/dominio/IP ai relativi range di rete.",
    fields: [
      { name: "domain", label: "Dominio", type: "text", placeholder: "example.com" },
      { name: "asn", label: "ASN", type: "text", placeholder: "AS14421" },
      { name: "org", label: "Organizzazione", type: "text", placeholder: "Example Inc" },
      { name: "ip", label: "IP", type: "text" },
    ],
  },
  {
    key: "uncover", label: "Uncover", category: "recon",
    desc: "Ricerca asset esposti via motori/search engine (Shodan/Censys/FOFA...). Richiede API key già configurate lato backend.",
    fields: [
      { name: "query", label: "Query", type: "text", required: true, placeholder: "ssl:example.com" },
      { name: "engines", label: "Motori (comma-sep)", type: "text", placeholder: "shodan,censys", toList: true },
      { name: "limit", label: "Limit", type: "number", default: 100, toInt: true },
    ],
  },
  {
    key: "subjs", label: "Subjs", category: "recon",
    desc: "Estrae URL di file JavaScript da una lista di subdomain/URL.",
    fields: [
      { name: "input_data", label: "Target (uno per riga)", type: "textarea", required: true, placeholder: "https://example.com", toList: true },
      { name: "complete_urls", label: "URL assolute complete", type: "checkbox", default: true },
    ],
  },
  {
    key: "linkfinder", label: "LinkFinder", category: "recon",
    desc: "Estrae endpoint/path interessanti da codice JavaScript.",
    fields: [
      { name: "input_target", label: "Input (URL, file JS, cartella o burp-xml)", type: "text", required: true, placeholder: "https://example.com/app.js" },
      { name: "domain_scope", label: "Domain scope", type: "text", placeholder: "example.com" },
    ],
  },
  {
    key: "github_subdomains", label: "GitHub Subdomains", category: "recon",
    desc: "Trova subdomain menzionati in codice pubblico su GitHub. Richiede un token GitHub.",
    fields: [
      { name: "domain", label: "Dominio", type: "text", required: true, placeholder: "example.com" },
      { name: "token", label: "GitHub token", type: "text", placeholder: "ghp_..." },
    ],
  },
  {
    key: "cloud_enum", label: "Cloud Enum", category: "recon",
    desc: "Enumerazione bucket/risorse cloud pubbliche esposte (AWS/Azure/GCP) a partire da una keyword.",
    fields: [
      { name: "keyword", label: "Keyword (nome org/progetto)", type: "text", required: true, placeholder: "acmecorp" },
      { name: "platforms", label: "Piattaforme (comma-sep)", type: "text", placeholder: "aws,azure,gcp", toList: true },
      { name: "quickscan", label: "Quick scan", type: "checkbox" },
    ],
  },
  {
    key: "fav_up", label: "Fav-Up", category: "recon",
    desc: "Hash della favicon di un target cercato su Shodan per trovare IP reali dietro CDN/WAF.",
    fields: [
      { name: "url", label: "URL", type: "text", required: true, placeholder: "https://example.com" },
    ],
  },
  {
    key: "gowitness", label: "Gowitness", category: "offensive",
    desc: "Screenshot automatico di host/URL web.",
    fields: [
      { name: "url", label: "URL singola", type: "text", placeholder: "https://example.com" },
      { name: "list_file", label: "List file (path, alternativo a URL)", type: "text" },
      { name: "threads", label: "Threads", type: "number", toInt: true },
    ],
  },
  {
    key: "testssl", label: "TestSSL", category: "offensive",
    desc: "Audit configurazione TLS/SSL: protocolli, cipher, vulnerabilità note, header di sicurezza.",
    fields: [
      { name: "target", label: "Target", type: "text", required: true, placeholder: "example.com:443" },
      { name: "vulnerabilities", label: "Check vulnerabilità (-U)", type: "checkbox", default: true },
      { name: "headers", label: "Security header (-h)", type: "checkbox", default: true },
      { name: "fast", label: "Fast mode", type: "checkbox" },
    ],
  },
  {
    key: "wafw00f", label: "Wafw00f", category: "offensive",
    desc: "Identificazione del WAF davanti a un target.",
    fields: [
      { name: "url", label: "URL", type: "text", required: true, placeholder: "https://example.com" },
      { name: "find_all", label: "Prova tutte le firme (-a)", type: "checkbox" },
    ],
  },
  {
    key: "arjun", label: "Arjun", category: "offensive",
    desc: "Scoperta di parametri HTTP nascosti (GET/POST/JSON/XML/header).",
    fields: [
      { name: "url", label: "URL", type: "text", required: true, placeholder: "https://example.com/api" },
      { name: "method", label: "Metodo", type: "select", options: ["GET","POST","JSON","XML","HEADERS"], default: "GET" },
      { name: "stable", label: "Modalità stabile", type: "checkbox" },
    ],
  },
  {
    key: "subjack", label: "Subjack", category: "offensive",
    desc: "Rileva possibili subdomain takeover (CNAME dangling) su una lista di subdomain già enumerati.",
    fields: [
      { name: "list_file", label: "List file subdomain (path)", type: "text", required: true, placeholder: "/data/subs.txt" },
      { name: "ssl_check", label: "Check SSL", type: "checkbox" },
      { name: "all_findings", label: "Mostra anche i non vulnerabili", type: "checkbox" },
    ],
  },
  {
    key: "graphw00f", label: "Graphw00f", category: "offensive",
    desc: "Fingerprinting del motore GraphQL (Apollo, Hasura, Graphene...) dietro un endpoint.",
    fields: [
      { name: "url", label: "URL endpoint GraphQL", type: "text", required: true, placeholder: "https://example.com/graphql" },
      { name: "find_mode", label: "Trova endpoint sull'host (-f)", type: "checkbox" },
      { name: "test_fingerprint", label: "Test fingerprint estesi (-t)", type: "checkbox" },
    ],
  },
];

export function findScanTool(key: string | null | undefined): ScanTool | undefined {
  return SCAN_TOOLS.find((t) => t.key === key);
}

export function scanToolMatchesFilter(t: ScanTool, q: string): boolean {
  const s = q.trim().toLowerCase();
  if (!s) return true;
  return t.label.toLowerCase().includes(s) || t.key.toLowerCase().includes(s) || t.desc.toLowerCase().includes(s);
}

export type FieldValues = Record<string, string | boolean>;

export function defaultValues(tool: ScanTool): FieldValues {
  const v: FieldValues = {};
  for (const f of tool.fields) {
    if (f.type === "checkbox") v[f.name] = !!f.default;
    else if (f.type === "select" || f.type === "flagselect") v[f.name] = String(f.default ?? f.options?.[0] ?? "");
    else v[f.name] = f.default === undefined ? "" : String(f.default);
  }
  return v;
}

export type BuildResult = { ok: true; params: Record<string, any> } | { ok: false; error: string };

export function buildParams(tool: ScanTool, values: FieldValues, advancedRaw: string): BuildResult {
  const params: Record<string, any> = {};
  for (const f of tool.fields) {
    const raw = values[f.name];
    if (f.type === "flagselect") {
      const opt = String(raw ?? "");
      if (opt) params[opt] = true;
      continue;
    }
    if (f.type === "checkbox") {
      const val = !!raw;
      if (val === false && !f.default) continue;
      params[f.name] = val;
      continue;
    }
    const text = String(raw ?? "").trim();
    if (!text) {
      if (f.required) return { ok: false, error: `Campo obbligatorio mancante: ${f.label}` };
      continue;
    }
    if (f.toInt) {
      const n = parseInt(text, 10);
      if (!Number.isFinite(n)) return { ok: false, error: `Valore numerico non valido: ${f.label}` };
      params[f.name] = n;
    } else if (f.toList) {
      const sep = f.type === "textarea" ? /[\n,]/ : /,/;
      params[f.name] = text.split(sep).map((s) => s.trim()).filter(Boolean);
    } else if (f.type === "textarea") {
      params[f.name] = text.split("\n").map((s) => s.trim()).filter(Boolean);
    } else {
      params[f.name] = text;
    }
  }
  const adv = advancedRaw.trim();
  if (adv) {
    let parsed: unknown;
    try {
      parsed = JSON.parse(adv);
    } catch (e: any) {
      return { ok: false, error: "JSON avanzato non valido: " + (e?.message || e) };
    }
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      return { ok: false, error: "JSON avanzato: serve un oggetto, es. {\"timeout\": 60}" };
    }
    Object.assign(params, parsed);
  }
  return { ok: true, params };
}
