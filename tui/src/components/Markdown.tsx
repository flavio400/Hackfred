import React from "react";
import { useTerminalDimensions } from "@opentui/react";
import { theme } from "../lib/theme";

const CODE_KEYWORDS = new Set([
  "const", "let", "var", "function", "return", "if", "else", "for", "while",
  "import", "export", "from", "default", "class", "new", "await", "async",
  "try", "catch", "throw", "true", "false", "null", "undefined", "def",
  "print", "lambda", "in", "and", "or", "not", "None", "True", "False",
]);

export function highlightYaml(line: string): React.ReactNode[] {
  const out: React.ReactNode[] = [];
  const push = (s: string, color: string) => {
    if (s) out.push(<span key={out.length} fg={color}>{s}</span>);
  };
  let i = 0;
  let atKey = true;
  const n = line.length;
  while (i < n) {
    const ch = line[i];
    // comment (outside string)
    if (ch === "#") {
      push(line.slice(i), theme.codeComment);
      break;
    }
    // quoted string
    if (ch === '"' || ch === "'" ) {
      const q = ch;
      let j = i + 1;
      while (j < n && line[j] !== q) {
        if (line[j] === "\\") j++;
        j++;
      }
      push(line.slice(i, Math.min(j + 1, n)), theme.codeString);
      i = Math.min(j + 1, n);
      atKey = false;
      continue;
    }
    // whitespace
    if (/\s/.test(ch)) {
      push(ch, theme.textDim);
      i++;
      continue;
    }
    // list indicator
    if (ch === "-" && (i === 0 || /\s/.test(line[i - 1])) && (i + 1 >= n || /\s/.test(line[i + 1]))) {
      push(ch, theme.textMuted);
      i++;
      continue;
    }
    // punctuation
    if (ch === ":" || ch === "{" || ch === "}" || ch === "[" || ch === "]" || ch === "," || ch === "|" || ch === ">") {
      push(ch, theme.textMuted);
      if (ch === ":") atKey = false;
      i++;
      continue;
    }
    // word / value
    let j = i;
    while (j < n && /[A-Za-z0-9_.\-]/.test(line[j])) j++;
    if (j > i) {
      const word = line.slice(i, j);
      if (atKey) {
        push(word, theme.accentText);
      } else if (word === "true" || word === "false" || word === "null" || word === "~" || word === "yes" || word === "no") {
        push(word, theme.codeKeyword);
      } else if (/^[0-9]+(\.[0-9]+)?$/.test(word)) {
        push(word, theme.codeNumber);
      } else {
        push(word, theme.text);
      }
      i = j;
      continue;
    }
    push(ch, theme.textDim);
    i++;
  }
  return out.length ? out : [<span key={0} fg={theme.text}> </span>];
}

export function highlightCode(line: string): React.ReactNode[] {
  const out: React.ReactNode[] = [];
  let i = 0;
  const push = (s: string, color: string) => {
    if (s) out.push(<span key={out.length} fg={color}>{s}</span>);
  };
  while (i < line.length) {
    // comment
    if (line.startsWith("//", i) || line.startsWith("#", i)) {
      push(line.slice(i), theme.codeComment);
      break;
    }
    const ch = line[i];
    // string
    if (ch === '"' || ch === "'" || ch === "`") {
      const q = ch;
      let j = i + 1;
      while (j < line.length && line[j] !== q) {
        if (line[j] === "\\") j++;
        j++;
      }
      push(line.slice(i, Math.min(j + 1, line.length)), theme.codeString);
      i = Math.min(j + 1, line.length);
      continue;
    }
    // number
    if (/[0-9]/.test(ch) && (i === 0 || !/[A-Za-z0-9_]/.test(line[i - 1]))) {
      let j = i;
      while (j < line.length && /[0-9.]/.test(line[j])) j++;
      push(line.slice(i, j), theme.codeNumber);
      i = j;
      continue;
    }
    // identifier / keyword
    if (/[A-Za-z_]/.test(ch)) {
      let j = i;
      while (j < line.length && /[A-Za-z0-9_]/.test(line[j])) j++;
      const word = line.slice(i, j);
      push(word, CODE_KEYWORDS.has(word) ? theme.codeKeyword : theme.codeFunction);
      i = j;
      continue;
    }
    push(ch, theme.textDim);
    i++;
  }
  return out.length ? out : [<span key={0} fg={theme.textDim}> </span>];
}


function inline(text: string, base: string): React.ReactNode[] {
  const out: React.ReactNode[] = [];
  const re = /(\*\*[^*]+\*\*|`[^`]+`|\*[^*\s][^*]*\*)/g;
  let last = 0;
  let m: RegExpExecArray | null;
  let k = 0;
  while ((m = re.exec(text))) {
    if (m.index > last) out.push(<span key={k++} fg={base}>{text.slice(last, m.index)}</span>);
    const tok = m[0];
    if (tok.startsWith("**")) out.push(<span key={k++} fg={theme.textBright}>{tok.slice(2, -2)}</span>);
    else if (tok.startsWith("`")) out.push(<span key={k++} fg={theme.code}>{tok.slice(1, -1)}</span>);
    else out.push(<span key={k++} fg={theme.textDim}>{tok.slice(1, -1)}</span>);
    last = m.index + tok.length;
  }
  if (last < text.length) out.push(<span key={k++} fg={base}>{text.slice(last)}</span>);
  return out.length ? out : [<span key={0} fg={base}> </span>];
}

// Larghezza di fence e righe orizzontali: dalla larghezza del terminale, con minimo e massimo
export function ruleWidth(termWidth: number): number {
  return Math.max(16, Math.min(80, Math.floor(termWidth * 0.5)));
}

export function Markdown(props: { text: string }) {
  const { width: termW } = useTerminalDimensions();
  const ruleW = ruleWidth(termW);
  const lines = (props.text || "").replace(/\r\n?/g, "\n").split("\n");
  const nodes: React.ReactNode[] = [];
  let inCode = false;
  let codeLang = "";
  lines.forEach((raw, i) => {
    const fence = raw.match(/^(\s*)```(\w*)/);
    if (fence) {
      if (!inCode) {
        codeLang = fence[2] || "";
        nodes.push(
          <text key={`fence-${i}`} fg={theme.textMuted}>
            {"╭─" + (codeLang ? ` ${codeLang} ` : " code ") + "─".repeat(Math.max(2, ruleW - 4 - (codeLang ? codeLang.length : 4)))}
          </text>,
        );
      } else {
        nodes.push(<text key={`fence-${i}`} fg={theme.textMuted}>{"╰" + "─".repeat(ruleW - 1)}</text>);
      }
      inCode = !inCode;
      return;
    }
    if (inCode) {
      const hl = /yaml|yml/i.test(codeLang) ? highlightYaml : highlightCode;
      nodes.push(
        <text key={i} bg={theme.codeBg}>
          <span fg={theme.textMuted}>{"│ "}</span>
          {hl(raw)}
        </text>,
      );
      return;
    }
    const h = raw.match(/^(#{1,6})\s+(.*)$/);
    if (h) {
      const color = h[1].length === 1 ? theme.accentText : h[1].length === 2 ? theme.textBright : theme.text;
      nodes.push(
        <text key={i} fg={color}>
          {h[1].length <= 2 ? "▸ " : "  "}{inline(h[2], color)}
        </text>,
      );
      return;
    }
    if (/^\s*([-*_])\1{2,}\s*$/.test(raw)) {
      nodes.push(<text key={i} fg={theme.textMuted}>{" ".repeat(2) + "─".repeat(Math.max(8, ruleW - 2))}</text>);
      return;
    }
    const bullet = raw.match(/^(\s*)[-*+]\s+(.*)$/);
    if (bullet) {
      nodes.push(
        <text key={i}>
          <span fg={theme.accent}>{bullet[1] + "• "}</span>
          {inline(bullet[2], theme.text)}
        </text>,
      );
      return;
    }
    const num = raw.match(/^(\s*)(\d+)[.)]\s+(.*)$/);
    if (num) {
      nodes.push(
        <text key={i}>
          <span fg={theme.accent}>{num[1] + num[2] + ". "}</span>
          {inline(num[3], theme.text)}
        </text>,
      );
      return;
    }
    const quote = raw.match(/^\s*>\s?(.*)$/);
    if (quote) {
      nodes.push(
        <text key={i}>
          <span fg={theme.accent}>{"┃ "}</span>
          {inline(quote[1], theme.textDim)}
        </text>,
      );
      return;
    }
    nodes.push(<text key={i}>{inline(raw, theme.text)}</text>);
  });
  return <box style={{ flexDirection: "column", gap: 0 }}>{nodes}</box>;
}
