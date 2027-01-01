#!/usr/bin/env node
/**
 * Zero-dependency JS/TS/MJS/CJS/MTS tokenizer and lightweight AST-level
 * MCP security analyzer. Outputs JSON findings to stdout.
 *
 * Usage:
 *   node js_mcp_ast.mjs [--ext .mjs] [--file path]   (reads source from stdin if --file omitted)
 */

import fs from "node:fs";
import vm from "node:vm";

const WILDCARD_HOSTS = new Set([
  "0.0.0.0",
  "::",
  "::0",
  "0:0:0:0:0:0:0:0",
  "::ffff:0.0.0.0",
  "::ffff:0:0",
]);

const CP_EXEC_FNS = new Set(["exec", "execSync"]);
const CP_SPAWN_FNS = new Set(["spawn", "spawnSync", "execFile", "execFileSync"]);
const CP_ALL_FNS = new Set([...CP_EXEC_FNS, ...CP_SPAWN_FNS]);
const VM_RUN_FNS = new Set([
  "runInNewContext",
  "runInThisContext",
  "runInContext",
  "runInScript",
]);

const GUARD_IDENTS = new Set([
  "allowedorigins",
  "allowed_origins",
  "allowedhosts",
  "allowed_hosts",
  "enablednsrebindingprotection",
  "dns_rebinding",
  "dnsrebinding",
  "validateorigin",
  "validate_origin",
  "checkorigin",
  "check_origin",
  "isallowedorigin",
  "is_allowed_origin",
  "hostheader",
  "host_header",
]);

const DISABLED_ORIGIN_IDENTS = new Set([
  "allowedorigins",
  "allowed_origins",
  "allowedhosts",
  "allowed_hosts",
]);

const HTTP_SERVER_IDENTS = new Set([
  "express",
  "fastify",
  "Hono",
  "StreamableHTTPServerTransport",
  "SSEServerTransport",
]);

const REGEX_PREV_KEYWORDS = new Set([
  "return",
  "typeof",
  "void",
  "delete",
  "in",
  "of",
  "case",
  "throw",
  "new",
  "yield",
  "await",
  "else",
  "do",
]);

const REGEX_PREV_PUNCT = new Set([
  "=",
  "(",
  ",",
  ":",
  ";",
  "!",
  "&",
  "|",
  "?",
  "{",
  "[",
  "~",
  "^",
  "+",
  "-",
  "*",
  "%",
  "==",
  "!=",
  "===",
  "!==",
  "&&",
  "||",
  "??",
  "=>",
]);

const MULTI_CHAR_PUNCT = [
  "===",
  "!==",
  "...",
  "==",
  "!=",
  "<=",
  ">=",
  "=>",
  "?.",
  "&&",
  "||",
  "??",
  "++",
  "--",
];

function isIdentStart(ch) {
  return (
    (ch >= "a" && ch <= "z") ||
    (ch >= "A" && ch <= "Z") ||
    ch === "_" ||
    ch === "$"
  );
}

function isIdentPart(ch) {
  return isIdentStart(ch) || (ch >= "0" && ch <= "9");
}

function isDigit(ch) {
  return ch >= "0" && ch <= "9";
}

function unescapeSimple(raw) {
  let out = "";
  for (let i = 0; i < raw.length; i += 1) {
    const ch = raw[i];
    if (ch === "\\" && i + 1 < raw.length) {
      i += 1;
      const nxt = raw[i];
      if (nxt === "n") out += "\n";
      else if (nxt === "r") out += "\r";
      else if (nxt === "t") out += "\t";
      else if (nxt === "0") out += "\0";
      else if (nxt === "x" && i + 2 < raw.length) {
        const hex = raw.slice(i + 1, i + 3);
        const code = Number.parseInt(hex, 16);
        if (!Number.isNaN(code)) {
          out += String.fromCharCode(code);
          i += 2;
        } else {
          out += nxt;
        }
      } else if (nxt === "u" && raw[i + 1] === "{") {
        // Bound scan to valid JS codepoint escape length (1..6 hex digits + '}').
        let closeBrace = -1;
        const limit = Math.min(raw.length, i + 2 + 8);
        for (let k = i + 2; k < limit; k += 1) {
          const chK = raw[k];
          if (chK === "}") {
            closeBrace = k;
            break;
          }
          if (!/[0-9a-fA-F]/.test(chK)) break;
        }
        if (closeBrace > i + 2) {
          const hex = raw.slice(i + 2, closeBrace);
          const code = Number.parseInt(hex, 16);
          if (!Number.isNaN(code) && code >= 0 && code <= 0x10ffff) {
            out += String.fromCodePoint(code);
            i = closeBrace;
          } else {
            out += nxt;
          }
        } else {
          out += nxt;
        }
      } else if (nxt === "u" && i + 4 < raw.length) {
        const hex = raw.slice(i + 1, i + 5);
        const code = Number.parseInt(hex, 16);
        if (!Number.isNaN(code)) {
          out += String.fromCharCode(code);
          i += 4;
        } else {
          out += nxt;
        }
      } else {
        out += nxt;
      }
    } else {
      out += ch;
    }
  }
  return out;
}

/**
 * Linear-time JS/TS tokenizer that strips comments while preserving exact
 * 1-based line numbers, string literals, template expressions, and regexes.
 */
function tokenize(src) {
  const tokens = [];
  const n = src.length;
  let i = 0;
  let line = 1;
  // Stack of brace depths for active template literal `${ ... }` expressions
  const templateBraceStack = [];

  // Handle shebang
  if (src.startsWith("#!")) {
    while (i < n && src[i] !== "\n") i += 1;
  }

  function scanTemplateChunk(startLine, isHead) {
    let raw = "";
    const tokLine = startLine;
    while (i < n) {
      const ch = src[i];
      if (ch === "\\") {
        raw += ch;
        if (i + 1 < n) {
          raw += src[i + 1];
          if (src[i + 1] === "\n") line += 1;
          i += 2;
        } else {
          i += 1;
        }
        continue;
      }
      if (ch === "`") {
        i += 1;
        tokens.push({
          type: isHead ? "string" : "template_tail",
          value: unescapeSimple(raw),
          raw,
          isTemplate: true,
          line: tokLine,
        });
        return;
      }
      if (ch === "$" && src[i + 1] === "{") {
        i += 2;
        tokens.push({
          type: isHead ? "template_head" : "template_middle",
          value: unescapeSimple(raw),
          raw,
          isTemplate: true,
          line: tokLine,
        });
        templateBraceStack.push(0);
        return;
      }
      if (ch === "\n") line += 1;
      raw += ch;
      i += 1;
    }
    tokens.push({
      type: "string",
      value: unescapeSimple(raw),
      raw,
      isTemplate: true,
      line: tokLine,
    });
  }

  function canStartRegex() {
    if (tokens.length === 0) return true;
    const prev = tokens[tokens.length - 1];
    if (prev.type === "punct") return REGEX_PREV_PUNCT.has(prev.value);
    if (prev.type === "ident") return REGEX_PREV_KEYWORDS.has(prev.value);
    if (prev.type === "template_head" || prev.type === "template_middle") {
      return true;
    }
    return false;
  }

  let unclosedRegexLine = -1;
  while (i < n) {
    const ch = src[i];

    // Whitespace
    if (ch === " " || ch === "\t" || ch === "\r" || ch === "\f" || ch === "\v") {
      i += 1;
      continue;
    }
    if (ch === "\n") {
      line += 1;
      i += 1;
      continue;
    }

    // Comments
    if (ch === "/" && src[i + 1] === "/") {
      i += 2;
      while (i < n && src[i] !== "\n") i += 1;
      continue;
    }
    if (ch === "/" && src[i + 1] === "*") {
      i += 2;
      while (i < n) {
        if (src[i] === "\n") line += 1;
        if (src[i] === "*" && src[i + 1] === "/") {
          i += 2;
          break;
        }
        i += 1;
      }
      continue;
    }

    // String literals
    if (ch === "'" || ch === '"') {
      const quote = ch;
      const tokLine = line;
      i += 1;
      let raw = "";
      while (i < n) {
        const c = src[i];
        if (c === "\\") {
          raw += c;
          if (i + 1 < n) {
            raw += src[i + 1];
            if (src[i + 1] === "\n") line += 1;
            i += 2;
          } else {
            i += 1;
          }
          continue;
        }
        if (c === quote) {
          i += 1;
          break;
        }
        if (c === "\n") {
          // Unterminated single-line string; stop so we don't eat the file
          break;
        }
        raw += c;
        i += 1;
      }
      tokens.push({
        type: "string",
        value: unescapeSimple(raw),
        raw,
        isTemplate: false,
        line: tokLine,
      });
      continue;
    }

    // Template literals
    if (ch === "`") {
      const tokLine = line;
      i += 1;
      scanTemplateChunk(tokLine, true);
      continue;
    }

    // Closing brace of template interpolation
    if (ch === "}" && templateBraceStack.length > 0) {
      const top = templateBraceStack[templateBraceStack.length - 1];
      if (top === 0) {
        templateBraceStack.pop();
        i += 1;
        scanTemplateChunk(line, false);
        continue;
      }
      templateBraceStack[templateBraceStack.length - 1] = top - 1;
      tokens.push({ type: "punct", value: "}", line });
      i += 1;
      continue;
    }
    if (ch === "{" && templateBraceStack.length > 0) {
      templateBraceStack[templateBraceStack.length - 1] += 1;
    }

    // Regex literal
    if (ch === "/" && line !== unclosedRegexLine && canStartRegex()) {
      const start = i;
      const tokLine = line;
      let j = i + 1;
      let inCC = false;
      let closed = false;
      while (j < n) {
        const c = src[j];
        if (c === "\n") break;
        if (c === "\\") {
          j += 2;
          continue;
        }
        if (c === "[") {
          inCC = true;
        } else if (c === "]" && inCC) {
          inCC = false;
        } else if (c === "/" && !inCC) {
          j += 1;
          while (j < n && /[a-z]/i.test(src[j])) j += 1;
          closed = true;
          break;
        }
        j += 1;
      }
      if (closed) {
        tokens.push({
          type: "regex",
          value: src.slice(start, j),
          line: tokLine,
        });
        i = j;
        continue;
      }
      unclosedRegexLine = tokLine;
    }

    // Numbers
    if (isDigit(ch)) {
      const start = i;
      const tokLine = line;
      while (i < n && (isIdentPart(src[i]) || src[i] === ".")) i += 1;
      tokens.push({ type: "number", value: src.slice(start, i), line: tokLine });
      continue;
    }

    // Identifiers / keywords
    if (isIdentStart(ch)) {
      const start = i;
      const tokLine = line;
      while (i < n && isIdentPart(src[i])) i += 1;
      tokens.push({ type: "ident", value: src.slice(start, i), line: tokLine });
      continue;
    }

    // Multi-char punctuation
    let matched = false;
    for (const op of MULTI_CHAR_PUNCT) {
      if (src.startsWith(op, i)) {
        tokens.push({ type: "punct", value: op, line });
        i += op.length;
        matched = true;
        break;
      }
    }
    if (matched) continue;

    // Single-char punctuation
    tokens.push({ type: "punct", value: ch, line });
    i += 1;
  }

  return tokens;
}

function expandIpv6ToGroups(addr) {
  let s = addr.toLowerCase();
  if (!s.includes(":")) return null;
  const halves = s.split("::");
  if (halves.length > 2) return null;
  const parsePart = (part, allowIpv4) => {
    if (!part) return [];
    const items = part.split(":");
    const out = [];
    for (let i = 0; i < items.length; i += 1) {
      const tok = items[i];
      if (tok.includes(".")) {
        if (!allowIpv4 || i !== items.length - 1) return null;
        const octs = tok.split(".");
        if (octs.length !== 4) return null;
        const nums = [];
        for (const o of octs) {
          if (!/^\d{1,3}$/.test(o)) return null;
          const v = Number(o);
          if (v > 255) return null;
          nums.push(v);
        }
        out.push((nums[0] << 8) | nums[1], (nums[2] << 8) | nums[3]);
      } else {
        if (!/^[0-9a-f]{1,4}$/.test(tok)) return null;
        out.push(parseInt(tok, 16));
      }
    }
    return out;
  };
  const left = parsePart(halves[0], halves.length === 1);
  if (left === null) return null;
  if (halves.length === 1) {
    return left.length === 8 ? left : null;
  }
  const right = parsePart(halves[1], true);
  if (right === null) return null;
  const missing = 8 - left.length - right.length;
  if (missing < 1) return null;
  return [...left, ...new Array(missing).fill(0), ...right];
}

function isWildcardHost(raw, allowEmpty = false) {
  if (typeof raw !== "string") return false;
  let s = raw.trim();
  if (!s) return allowEmpty;
  if (/^(?:https?|wss?|tcp):\/\//i.test(s)) {
    const after = s.split("://", 2)[1] || "";
    s = after.split(/[/?#]/, 1)[0];
  } else {
    s = s.split(/[/?#]/, 1)[0];
  }
  const atIdx = s.lastIndexOf("@");
  if (atIdx !== -1) s = s.slice(atIdx + 1);
  if (s.startsWith("[")) {
    const end = s.indexOf("]");
    if (end === -1) return false;
    s = s.slice(1, end);
  } else {
    const colons = (s.match(/:/g) || []).length;
    if (colons === 1) s = s.split(":", 1)[0];
  }
  const pct = s.indexOf("%");
  if (pct !== -1) s = s.slice(0, pct);
  const low = s.toLowerCase();
  if (!low) return allowEmpty;
  if (WILDCARD_HOSTS.has(low)) return true;
  if (low.includes(":")) {
    const groups = expandIpv6ToGroups(low);
    if (groups) {
      const allZero = groups.every((g) => g === 0);
      if (allZero) return true;
      const isV4Mapped =
        groups[0] === 0 &&
        groups[1] === 0 &&
        groups[2] === 0 &&
        groups[3] === 0 &&
        groups[4] === 0 &&
        groups[5] === 0xffff &&
        groups[6] === 0 &&
        groups[7] === 0;
      if (isV4Mapped) return true;
    }
  }
  return false;
}

const _matchCache = new WeakMap();

function getMatchingDelims(tokens) {
  let cached = _matchCache.get(tokens);
  if (cached) return cached;
  const map = new Int32Array(tokens.length);
  map.fill(-1);
  const parenStack = [];
  const braceStack = [];
  const bracketStack = [];
  for (let i = 0; i < tokens.length; i += 1) {
    const t = tokens[i];
    if (t.type !== "punct") continue;
    const v = t.value;
    if (v === "(") parenStack.push(i);
    else if (v === ")" && parenStack.length > 0) map[parenStack.pop()] = i;
    else if (v === "{") braceStack.push(i);
    else if (v === "}" && braceStack.length > 0) map[braceStack.pop()] = i;
    else if (v === "[") bracketStack.push(i);
    else if (v === "]" && bracketStack.length > 0) map[bracketStack.pop()] = i;
  }
  _matchCache.set(tokens, map);
  return map;
}

function isModuleName(modName, target) {
  if (typeof modName !== "string") return false;
  const clean = modName.trim();
  return clean === target || clean === `node:${target}`;
}

function matchCallEnd(tokens, openParenIdx) {
  if (!tokens[openParenIdx] || tokens[openParenIdx].value !== "(") return -1;
  return getMatchingDelims(tokens)[openParenIdx];
}

function matchBraceEnd(tokens, openBraceIdx) {
  if (!tokens[openBraceIdx] || tokens[openBraceIdx].value !== "{") return -1;
  return getMatchingDelims(tokens)[openBraceIdx];
}

function splitTopLevelArgs(tokens, openParenIdx, closeParenIdx) {
  const matchMap = getMatchingDelims(tokens);
  const args = [];
  let cur = [];
  let braceDepth = 0;
  for (let i = openParenIdx + 1; i < closeParenIdx; i += 1) {
    const t = tokens[i];
    if (t.type === "punct") {
      if (t.value === "," && braceDepth === 0) {
        args.push(cur);
        cur = [];
        continue;
      }
      if (t.value === "{" && braceDepth === 0 && cur.length === 0) {
        // Keep top-level object literal keys/values for objectArgHasTrueProp / objectArgHostProp.
        braceDepth = 1;
        cur.push(t);
        continue;
      }
      if (t.value === "}" && braceDepth === 1) {
        braceDepth = 0;
        cur.push(t);
        continue;
      }
      if (t.value === "(" || t.value === "[" || t.value === "{") {
        const md = matchMap[i];
        if (md !== -1 && md < closeParenIdx) {
          // Jump nested groups in O(1); inner calls are visited directly in Pass 2.
          cur.push(t);
          cur.push(tokens[md]);
          i = md;
          continue;
        }
      }
    }
    cur.push(t);
  }
  if (cur.length > 0 || args.length > 0) args.push(cur);
  return args;
}

function resolveStringArg(argTokens, stringBindings) {
  if (!argTokens || argTokens.length === 0) return null;
  if (argTokens[0].type === "string") {
    const restIsCast =
      argTokens.length === 1 ||
      (argTokens.length >= 2 &&
        argTokens[1].type === "ident" &&
        argTokens[1].value === "as");
    return restIsCast ? argTokens[0].value : null;
  }
  if (argTokens[0].type === "ident") {
    const restIsCast =
      argTokens.length === 1 ||
      (argTokens.length >= 2 &&
        argTokens[1].type === "ident" &&
        argTokens[1].value === "as");
    if (restIsCast && stringBindings.has(argTokens[0].value)) {
      return stringBindings.get(argTokens[0].value);
    }
  }
  return null;
}

function objectArgHasTrueProp(argTokens, propName, boolBindings, stringBindings = null) {
  if (!argTokens || argTokens.length < 3) return false;
  if (argTokens[0].type !== "punct" || argTokens[0].value !== "{") return false;
  let depth = 0;
  let parenDepth = 0;
  let bracketDepth = 0;
  for (let i = 1; i < argTokens.length; i += 1) {
    const t = argTokens[i];
    if (t.type === "punct") {
      if (t.value === "{") { depth += 1; continue; }
      if (t.value === "}") { if (depth === 0) break; depth -= 1; continue; }
      if (t.value === "(") { parenDepth += 1; continue; }
      if (t.value === ")" && parenDepth > 0) { parenDepth -= 1; continue; }
      if (t.value === "[") { bracketDepth += 1; continue; }
      if (t.value === "]" && bracketDepth > 0) { bracketDepth -= 1; continue; }
    }
    if (depth === 0 && parenDepth === 0 && bracketDepth === 0) {
      const keyMatch =
        (t.type === "ident" || t.type === "string") && t.value === propName;
      if (
        keyMatch &&
        t.type === "ident" &&
        argTokens[i - 1]?.type === "punct" &&
        (argTokens[i - 1].value === "{" || argTokens[i - 1].value === ",") &&
        argTokens[i + 1]?.type === "punct" &&
        (argTokens[i + 1].value === "," || argTokens[i + 1].value === "}") &&
        (boolBindings.get(t.value) === true ||
          (stringBindings && stringBindings.has(t.value) && stringBindings.get(t.value).length > 0))
      ) {
        return true;
      }
      if (
        keyMatch &&
        argTokens[i - 1]?.type === "punct" &&
        (argTokens[i - 1].value === "{" || argTokens[i - 1].value === ",") &&
        argTokens[i + 1]?.type === "punct" &&
        argTokens[i + 1].value === ":"
      ) {
        const valTok = argTokens[i + 2];
        if (!valTok) continue;
        const afterVal = argTokens[i + 3];
        if (
          (afterVal?.type === "punct" && ASI_CONTINUATION_PUNCTS.has(afterVal.value)) ||
          (afterVal?.type === "ident" && ASI_CONTINUATION_KEYWORDS.has(afterVal.value))
        ) {
          continue;
        }
        if (valTok.type === "ident" && valTok.value === "true") return true;
        if (valTok.type === "ident" && boolBindings.get(valTok.value) === true) {
          return true;
        }
        if (stringBindings && valTok.type === "string" && valTok.value.length > 0) {
          return true;
        }
        if (
          stringBindings &&
          valTok.type === "ident" &&
          stringBindings.has(valTok.value) &&
          stringBindings.get(valTok.value).length > 0
        ) {
          return true;
        }
      }
    }
  }
  return false;
}

function objectArgHostProp(argTokens, stringBindings) {
  if (!argTokens || argTokens.length < 3) return null;
  if (argTokens[0].type !== "punct" || argTokens[0].value !== "{") return null;
  let depth = 0;
  let parenDepth = 0;
  let bracketDepth = 0;
  for (let i = 1; i < argTokens.length; i += 1) {
    const t = argTokens[i];
    if (t.type === "punct") {
      if (t.value === "{") { depth += 1; continue; }
      if (t.value === "}") { if (depth === 0) break; depth -= 1; continue; }
      if (t.value === "(") { parenDepth += 1; continue; }
      if (t.value === ")" && parenDepth > 0) { parenDepth -= 1; continue; }
      if (t.value === "[") { bracketDepth += 1; continue; }
      if (t.value === "]" && bracketDepth > 0) { bracketDepth -= 1; continue; }
    }
    if (depth === 0 && parenDepth === 0 && bracketDepth === 0) {
      const keyLow =
        t.type === "ident" || t.type === "string" ? t.value.toLowerCase() : "";
      if (
        (keyLow === "host" || keyLow === "hostname") &&
        argTokens[i - 1]?.type === "punct" &&
        (argTokens[i - 1].value === "{" || argTokens[i - 1].value === ",") &&
        argTokens[i + 1]?.type === "punct" &&
        argTokens[i + 1].value === ":"
      ) {
        const valTok = argTokens[i + 2];
        if (!valTok) continue;
        const afterVal = argTokens[i + 3];
        if (
          (afterVal?.type === "punct" && ASI_CONTINUATION_PUNCTS.has(afterVal.value)) ||
          (afterVal?.type === "ident" && ASI_CONTINUATION_KEYWORDS.has(afterVal.value))
        ) {
          continue;
        }
        if (valTok.type === "string") {
          return { value: valTok.value, line: valTok.line, varName: null };
        }
        if (valTok.type === "ident" && stringBindings.has(valTok.value)) {
          return {
            value: stringBindings.get(valTok.value),
            line: valTok.line,
            varName: valTok.value,
          };
        }
      } else if (
        (keyLow === "host" || keyLow === "hostname") &&
        argTokens[i - 1]?.type === "punct" &&
        (argTokens[i - 1].value === "{" || argTokens[i - 1].value === ",") &&
        argTokens[i + 1]?.type === "punct" &&
        (argTokens[i + 1].value === "," || argTokens[i + 1].value === "}") &&
        t.type === "ident" &&
        stringBindings.has(t.value)
      ) {
        // Shorthand `{ host }`
        return {
          value: stringBindings.get(t.value),
          line: t.line,
          varName: t.value,
        };
      }
    }
  }
  return null;
}

function parseDestructuredNames(tokens, openBraceIdx, closeBraceIdx) {
  // Returns list of { exported, local } for `{ exec: run, spawn }` or `{ exec as run }`
  const pairs = [];
  let i = openBraceIdx + 1;
  while (i < closeBraceIdx) {
    const t = tokens[i];
    if (t.type !== "ident" && t.type !== "string") {
      i += 1;
      continue;
    }
    if (t.type === "ident" && t.value === "type") {
      i += 1;
      continue;
    }
    const exported = t.value;
    let local = exported;
    const nxt = tokens[i + 1];
    if (nxt?.type === "punct" && nxt.value === ":") {
      const aliasTok = tokens[i + 2];
      if (aliasTok?.type === "ident") {
        local = aliasTok.value;
        i += 3;
      } else {
        i += 2;
      }
    } else if (nxt?.type === "ident" && nxt.value === "as") {
      const aliasTok = tokens[i + 2];
      if (aliasTok?.type === "ident") {
        local = aliasTok.value;
        i += 3;
      } else {
        i += 2;
      }
    } else {
      i += 1;
    }
    pairs.push({ exported, local });
    while (i < closeBraceIdx && tokens[i].value !== ",") i += 1;
    if (tokens[i]?.value === ",") i += 1;
  }
  return pairs;
}

function isRequireCall(tokens, idx, targetMod) {
  return (
    tokens[idx]?.type === "ident" &&
    tokens[idx].value === "require" &&
    tokens[idx + 1]?.type === "punct" &&
    tokens[idx + 1].value === "(" &&
    tokens[idx + 2]?.type === "string" &&
    isModuleName(tokens[idx + 2].value, targetMod) &&
    tokens[idx + 3]?.type === "punct" &&
    tokens[idx + 3].value === ")"
  );
}

const TS_STMT_START_KEYWORDS = new Set([
  "const", "let", "var", "function", "async", "class", "import", "export",
  "return", "if", "else", "for", "while", "do", "switch", "try", "catch",
  "finally", "throw", "type", "interface", "enum", "declare", "namespace",
]);

function skipTypeAnnotation(tokens, idx) {
  // Given index at `:`, skip a simple TS type annotation until `=`, `;`, or ASI newline boundary
  if (tokens[idx]?.type !== "punct" || tokens[idx].value !== ":") return idx;
  const matchMap = getMatchingDelims(tokens);
  let i = idx + 1;
  let angle = 0;
  let prevLine = tokens[idx].line;
  while (i < tokens.length) {
    const t = tokens[i];
    if (
      t.type === "ident" &&
      ((t.value === "const" && !(tokens[i - 1]?.type === "ident" && tokens[i - 1].value === "as")) ||
        t.value === "let" ||
        t.value === "var")
    ) {
      return i;
    }
    if (
      angle === 0 &&
      t.line > prevLine &&
      t.type === "ident" &&
      (TS_STMT_START_KEYWORDS.has(t.value) ||
        tokens[i - 1]?.type === "ident" ||
        (tokens[i - 1]?.type === "punct" &&
          (tokens[i - 1].value === ">" ||
            tokens[i - 1].value === "]" ||
            tokens[i - 1].value === ")" ||
            tokens[i - 1].value === "}")))
    ) {
      return i;
    }
    if (t.type === "punct") {
      if (t.value === "(" || t.value === "[" || t.value === "{") {
        const md = matchMap[i];
        if (md === -1) return i;
        prevLine = tokens[md]?.line ?? t.line;
        i = md + 1;
        continue;
      }
      if (t.value === "<") angle += 1;
      else if (t.value === ">" && angle > 0) angle -= 1;
      else if (angle === 0 && (t.value === "=" || t.value === ";" || t.value === ",")) {
        return i;
      }
    }
    prevLine = t.line;
    i += 1;
  }
  return i;
}

function isDotAt(tokens, idx) {
  return (
    tokens[idx]?.type === "punct" &&
    (tokens[idx].value === "." || tokens[idx].value === "?.")
  );
}

function callParenAt(tokens, idx) {
  if (tokens[idx]?.type === "punct" && tokens[idx].value === "(") return idx;
  if (
    tokens[idx]?.type === "punct" &&
    tokens[idx].value === "?." &&
    tokens[idx + 1]?.type === "punct" &&
    tokens[idx + 1].value === "("
  ) {
    return idx + 1;
  }
  return -1;
}

function matchDynamicImportEnd(tokens, idx, targetMod, nextNonParen = null) {
  let k = idx;
  let openParens = 0;
  if (nextNonParen !== null) {
    k = nextNonParen[idx];
    openParens = k - idx;
  } else {
    while (tokens[k]?.type === "punct" && tokens[k].value === "(") {
      openParens += 1;
      k += 1;
    }
  }
  if (tokens[k]?.type === "ident" && tokens[k].value === "await") k += 1;
  let innerParens = 0;
  if (nextNonParen !== null && k < tokens.length) {
    const k2 = nextNonParen[k];
    innerParens = k2 - k;
    k = k2;
  } else {
    while (tokens[k]?.type === "punct" && tokens[k].value === "(") {
      innerParens += 1;
      k += 1;
    }
  }
  if (
    tokens[k]?.type === "ident" &&
    tokens[k].value === "import" &&
    tokens[k + 1]?.type === "punct" &&
    tokens[k + 1].value === "(" &&
    tokens[k + 2]?.type === "string" &&
    isModuleName(tokens[k + 2].value, targetMod) &&
    tokens[k + 3]?.type === "punct" &&
    tokens[k + 3].value === ")"
  ) {
    let end = k + 4;
    for (let p = 0; p < innerParens + openParens; p += 1) {
      if (tokens[end]?.type !== "punct" || tokens[end].value !== ")") {
        return -1;
      }
      end += 1;
    }
    return end;
  }
  return -1;
}

function isDynamicImportCall(tokens, idx, targetMod) {
  return matchDynamicImportEnd(tokens, idx, targetMod) !== -1;
}

const ASI_CONTINUATION_PUNCTS = new Set([
  "?", "&", "|", "&&", "||", "??", "+", "-", "*", "/", "%", ".", "?.", "[", "(", ":",
  "<", ">", "<=", ">=", "==", "===", "!=", "!==",
]);
const ASI_CONTINUATION_KEYWORDS = new Set(["in", "instanceof"]);
const EXPR_PREFIX_KEYWORDS = new Set([
  "return", "await", "yield", "throw", "void", "typeof", "delete",
  "case", "in", "of", "else", "do", "new", "instanceof", "default",
]);

function analyze(src) {
  const tokens = tokenize(src);
  const findings = [];
  const seen = new Set();

  function addFinding(severity, code, message, line) {
    let kind = "";
    if (code === "MCP_WILDCARD_BIND_OR_MISSING_ORIGIN") {
      kind = message.toLowerCase().includes("origin/host") ? ":origin" : ":bind";
    }
    const key = `${code}:${line}${kind}`;
    if (seen.has(key)) return;
    seen.add(key);
    findings.push({ severity, code, message, line });
  }

  // Pass 1: Collect bindings & imports
  const stringBindings = new Map();
  const boolBindings = new Map();
  const cpModules = new Set();
  const cpFnBindings = new Map(); // localName -> canonicalName
  const vmModules = new Set();
  const vmFnBindings = new Map(); // localName -> canonicalName

  let hasStdioTransport = false;
  let hasProcessStdin = false;
  let hasMcpSdk = false;
  let serverLine = null;
  let listenLine = null;
  let hasOriginHostGuard = false;
  let originDisabled = false;
  const originDisabledArraySpans = [];
  let hasStdinTeardown = false;

  const n = tokens.length;
  for (let i = 0; i < n; i += 1) {
    const t = tokens[i];

    // ESM import statements
    if (t.type === "ident" && t.value === "import") {
      let j = i + 1;
      if (
        tokens[j]?.type === "ident" &&
        tokens[j].value === "type" &&
        tokens[j + 1] &&
        (
          (tokens[j + 1].type === "punct" && (tokens[j + 1].value === "{" || tokens[j + 1].value === "*")) ||
          (tokens[j + 1].type === "ident" && tokens[j + 1].value !== "from")
        )
      ) {
        // Type-only import cannot execute runtime code or imports.
        // Stop after `from "<spec>"` (handling ASI without trailing semicolon).
        const startLine = t.line;
        j += 1;
        let sawFrom = false;
        while (j < n) {
          const tj = tokens[j];
          if (tj.type === "punct" && tj.value === ";") break;
          if (sawFrom && tj.type === "string") break;
          if (tj.type === "ident" && tj.value === "from") sawFrom = true;
          else if (!sawFrom && tj.line > startLine && tj.type === "ident" && tj.value === "import") {
            j -= 1;
            break;
          }
          j += 1;
        }
        i = j;
        continue;
      }
      let defaultName = null;
      let nsName = null;
      let namedPairs = [];
      if (tokens[j]?.type === "punct" && tokens[j].value === "*") {
        if (
          tokens[j + 1]?.type === "ident" &&
          tokens[j + 1].value === "as" &&
          tokens[j + 2]?.type === "ident"
        ) {
          nsName = tokens[j + 2].value;
          j += 3;
        }
      } else if (tokens[j]?.type === "punct" && tokens[j].value === "{") {
        const endB = matchBraceEnd(tokens, j);
        if (endB !== -1) {
          namedPairs = parseDestructuredNames(tokens, j, endB);
          j = endB + 1;
        }
      } else if (tokens[j]?.type === "ident") {
        defaultName = tokens[j].value;
        j += 1;
        if (tokens[j]?.type === "punct" && tokens[j].value === ",") {
          j += 1;
          if (tokens[j]?.type === "punct" && tokens[j].value === "{") {
            const endB = matchBraceEnd(tokens, j);
            if (endB !== -1) {
              namedPairs = parseDestructuredNames(tokens, j, endB);
              j = endB + 1;
            }
          } else if (
            tokens[j]?.type === "punct" &&
            tokens[j].value === "*" &&
            tokens[j + 1]?.value === "as" &&
            tokens[j + 2]?.type === "ident"
          ) {
            nsName = tokens[j + 2].value;
            j += 3;
          }
        }
      }
      if (
        tokens[j]?.type === "ident" &&
        tokens[j].value === "from" &&
        tokens[j + 1]?.type === "string"
      ) {
        const mod = tokens[j + 1].value;
        if (isModuleName(mod, "child_process")) {
          if (defaultName) cpModules.add(defaultName);
          if (nsName) cpModules.add(nsName);
          for (const { exported, local } of namedPairs) {
            if (CP_ALL_FNS.has(exported)) cpFnBindings.set(local, exported);
          }
        } else if (isModuleName(mod, "vm")) {
          if (defaultName) vmModules.add(defaultName);
          if (nsName) vmModules.add(nsName);
          for (const { exported, local } of namedPairs) {
            if (VM_RUN_FNS.has(exported)) vmFnBindings.set(local, exported);
          }
        } else if (
          mod === "@modelcontextprotocol/sdk" ||
          mod.startsWith("@modelcontextprotocol/sdk/")
        ) {
          hasMcpSdk = true;
        }
      }
      continue;
    }

    // const / let / var declarations (handles comma-separated declarators)
    if (
      t.type === "ident" &&
      (t.value === "const" || t.value === "let" || t.value === "var")
    ) {
      let declIdx = i + 1;
      const declMatchMap = getMatchingDelims(tokens);
      while (declIdx < n) {
        const next = tokens[declIdx];
        if (!next) break;
        if (next.type === "punct" && next.value === "{") {
          const endB = matchBraceEnd(tokens, declIdx);
          if (endB === -1) break;
          let eqIdx = endB + 1;
          if (tokens[eqIdx]?.value === ":") eqIdx = skipTypeAnnotation(tokens, eqIdx);
          if (tokens[eqIdx]?.type === "punct" && tokens[eqIdx].value === "=") {
            const rhs = eqIdx + 1;
            const pairs = parseDestructuredNames(tokens, declIdx, endB);
            if (isRequireCall(tokens, rhs, "child_process") || isDynamicImportCall(tokens, rhs, "child_process")) {
              for (const { exported, local } of pairs) {
                if (CP_ALL_FNS.has(exported)) cpFnBindings.set(local, exported);
              }
            } else if (isRequireCall(tokens, rhs, "vm") || isDynamicImportCall(tokens, rhs, "vm")) {
              for (const { exported, local } of pairs) {
                if (VM_RUN_FNS.has(exported)) vmFnBindings.set(local, exported);
              }
            } else if (tokens[rhs]?.type === "ident" && cpModules.has(tokens[rhs].value)) {
              for (const { exported, local } of pairs) {
                if (CP_ALL_FNS.has(exported)) cpFnBindings.set(local, exported);
              }
            } else if (tokens[rhs]?.type === "ident" && vmModules.has(tokens[rhs].value)) {
              for (const { exported, local } of pairs) {
                if (VM_RUN_FNS.has(exported)) vmFnBindings.set(local, exported);
              }
            }
            declIdx = rhs;
          } else {
            declIdx = eqIdx;
          }
        } else if (next.type === "punct" && next.value === "[") {
          const endArr = declMatchMap[declIdx];
          if (endArr === -1) break;
          let eqIdx = endArr + 1;
          if (tokens[eqIdx]?.value === ":") eqIdx = skipTypeAnnotation(tokens, eqIdx);
          declIdx = tokens[eqIdx]?.type === "punct" && tokens[eqIdx].value === "=" ? eqIdx + 1 : eqIdx;
        } else if (next.type === "ident") {
          const name = next.value;
          let eqIdx = declIdx + 1;
          if (tokens[eqIdx]?.value === ":") eqIdx = skipTypeAnnotation(tokens, eqIdx);
          if (tokens[eqIdx]?.type === "punct" && tokens[eqIdx].value === "=") {
            const rhs = eqIdx + 1;
            const rhsTok = tokens[rhs];
            if (!rhsTok) break;
            const rhsAfter = tokens[rhs + 1];
            const rhsLitContinued =
              (rhsAfter?.type === "punct" && ASI_CONTINUATION_PUNCTS.has(rhsAfter.value)) ||
              (rhsAfter?.type === "ident" && ASI_CONTINUATION_KEYWORDS.has(rhsAfter.value));
            if (rhsTok.type === "string" && !rhsLitContinued) {
              stringBindings.set(name, rhsTok.value);
            } else if (rhsTok.type === "ident" && rhsTok.value === "true" && !rhsLitContinued) {
              boolBindings.set(name, true);
            } else if (rhsTok.type === "ident" && rhsTok.value === "false" && !rhsLitContinued) {
              boolBindings.set(name, false);
            } else if (isRequireCall(tokens, rhs, "child_process") || isDynamicImportCall(tokens, rhs, "child_process")) {
              const dotBase = isRequireCall(tokens, rhs, "child_process")
                ? rhs + 4
                : matchDynamicImportEnd(tokens, rhs, "child_process");
              const dynBr =
                dotBase !== -1 && tokens[dotBase]?.type === "punct" && tokens[dotBase].value === "["
                  ? dotBase
                  : dotBase !== -1 &&
                    tokens[dotBase]?.type === "punct" &&
                    tokens[dotBase].value === "?." &&
                    tokens[dotBase + 1]?.type === "punct" &&
                    tokens[dotBase + 1].value === "["
                  ? dotBase + 1
                  : -1;
              const kt = dynBr !== -1 && tokens[dynBr + 2]?.type === "punct" && tokens[dynBr + 2].value === "]" ? tokens[dynBr + 1] : null;
              const brP = kt?.type === "string" ? kt.value : kt?.type === "ident" && stringBindings.has(kt.value) ? stringBindings.get(kt.value) : null;
              if (
                dotBase !== -1 &&
                isDotAt(tokens, dotBase) &&
                tokens[dotBase + 1]?.type === "ident" &&
                CP_ALL_FNS.has(tokens[dotBase + 1].value)
              ) {
                cpFnBindings.set(name, tokens[dotBase + 1].value);
              } else if (brP !== null && CP_ALL_FNS.has(brP)) {
                cpFnBindings.set(name, brP);
              } else {
                cpModules.add(name);
              }
            } else if (isRequireCall(tokens, rhs, "vm") || isDynamicImportCall(tokens, rhs, "vm")) {
              const dotBase = isRequireCall(tokens, rhs, "vm")
                ? rhs + 4
                : matchDynamicImportEnd(tokens, rhs, "vm");
              const dynBr =
                dotBase !== -1 && tokens[dotBase]?.type === "punct" && tokens[dotBase].value === "["
                  ? dotBase
                  : dotBase !== -1 &&
                    tokens[dotBase]?.type === "punct" &&
                    tokens[dotBase].value === "?." &&
                    tokens[dotBase + 1]?.type === "punct" &&
                    tokens[dotBase + 1].value === "["
                  ? dotBase + 1
                  : -1;
              const kt = dynBr !== -1 && tokens[dynBr + 2]?.type === "punct" && tokens[dynBr + 2].value === "]" ? tokens[dynBr + 1] : null;
              const brP = kt?.type === "string" ? kt.value : kt?.type === "ident" && stringBindings.has(kt.value) ? stringBindings.get(kt.value) : null;
              if (
                dotBase !== -1 &&
                isDotAt(tokens, dotBase) &&
                tokens[dotBase + 1]?.type === "ident" &&
                VM_RUN_FNS.has(tokens[dotBase + 1].value)
              ) {
                vmFnBindings.set(name, tokens[dotBase + 1].value);
              } else if (brP !== null && VM_RUN_FNS.has(brP)) {
                vmFnBindings.set(name, brP);
              } else {
                vmModules.add(name);
              }
            } else if (rhsTok.type === "ident") {
              const mbrBr =
                tokens[rhs + 1]?.type === "punct" && tokens[rhs + 1].value === "["
                  ? rhs + 1
                  : tokens[rhs + 1]?.type === "punct" &&
                    tokens[rhs + 1].value === "?." &&
                    tokens[rhs + 2]?.type === "punct" &&
                    tokens[rhs + 2].value === "["
                  ? rhs + 2
                  : -1;
              const mKt = mbrBr !== -1 && tokens[mbrBr + 2]?.type === "punct" && tokens[mbrBr + 2].value === "]" ? tokens[mbrBr + 1] : null;
              const mBrProp = mKt?.type === "string" ? mKt.value : mKt?.type === "ident" && stringBindings.has(mKt.value) ? stringBindings.get(mKt.value) : null;
              if (isDotAt(tokens, rhs + 1) && tokens[rhs + 2]?.type === "ident") {
                if (cpModules.has(rhsTok.value) && CP_ALL_FNS.has(tokens[rhs + 2].value)) {
                  cpFnBindings.set(name, tokens[rhs + 2].value);
                } else if (vmModules.has(rhsTok.value) && VM_RUN_FNS.has(tokens[rhs + 2].value)) {
                  vmFnBindings.set(name, tokens[rhs + 2].value);
                }
              } else if (mBrProp !== null) {
                if (cpModules.has(rhsTok.value) && CP_ALL_FNS.has(mBrProp)) {
                  cpFnBindings.set(name, mBrProp);
                } else if (vmModules.has(rhsTok.value) && VM_RUN_FNS.has(mBrProp)) {
                  vmFnBindings.set(name, mBrProp);
                }
              } else if (
                !tokens[rhs + 1] ||
                (tokens[rhs + 1].line > rhsTok.line &&
                  !(tokens[rhs + 1].type === "punct" && ASI_CONTINUATION_PUNCTS.has(tokens[rhs + 1].value)) &&
                  !(tokens[rhs + 1].type === "ident" && ASI_CONTINUATION_KEYWORDS.has(tokens[rhs + 1].value))) ||
                tokens[rhs + 1].value === ";" ||
                tokens[rhs + 1].value === "," ||
                tokens[rhs + 1].value === "as"
              ) {
                if (stringBindings.has(rhsTok.value)) stringBindings.set(name, stringBindings.get(rhsTok.value));
                if (boolBindings.has(rhsTok.value)) boolBindings.set(name, boolBindings.get(rhsTok.value));
                if (cpFnBindings.has(rhsTok.value)) cpFnBindings.set(name, cpFnBindings.get(rhsTok.value));
                if (cpModules.has(rhsTok.value)) cpModules.add(name);
                if (vmFnBindings.has(rhsTok.value)) vmFnBindings.set(name, vmFnBindings.get(rhsTok.value));
                if (vmModules.has(rhsTok.value)) vmModules.add(name);
              }
            }
            declIdx = rhs;
          } else {
            declIdx = eqIdx;
          }
        } else {
          break;
        }
        // Advance past this declarator's initializer to `,` or `;` / newline boundary
        let pDepth = 0;
        let bDepth = 0;
        let kDepth = 0;
        let prevLine = tokens[declIdx - 1]?.line ?? t.line;
        let foundComma = false;
        while (declIdx < n) {
          const dt = tokens[declIdx];
          if (pDepth === 0 && bDepth === 0 && kDepth === 0) {
            if (dt.type === "punct" && dt.value === ",") {
              declIdx += 1;
              foundComma = true;
              break;
            }
            if (dt.type === "punct" && dt.value === ";") {
              break;
            }
            if (
              dt.type === "ident" &&
              ((dt.value === "const" && !(tokens[declIdx - 1]?.type === "ident" && tokens[declIdx - 1].value === "as")) ||
                dt.value === "let" ||
                dt.value === "var" ||
                (dt.line > prevLine && TS_STMT_START_KEYWORDS.has(dt.value)))
            ) {
              break;
            }
          }
          if (dt.type === "punct") {
            if (dt.value === "(" || dt.value === "[" || dt.value === "{") {
              const md = declMatchMap[declIdx];
              if (md !== -1) {
                prevLine = tokens[md]?.line ?? dt.line;
                declIdx = md + 1;
                continue;
              }
              // Unclosed delimiter means depth can never return to 0 before EOF.
              break;
            } else if (dt.value === ")" && pDepth > 0) pDepth -= 1;
            else if (dt.value === "]" && bDepth > 0) bDepth -= 1;
            else if (dt.value === "}" && kDepth > 0) kDepth -= 1;
          }
          prevLine = dt.line;
          declIdx += 1;
        }
        if (!foundComma) break;
      }
      continue;
    }

    // Track require("@modelcontextprotocol/sdk...") anywhere
    if (
      t.type === "ident" &&
      t.value === "require" &&
      tokens[i + 1]?.value === "(" &&
      tokens[i + 2]?.type === "string"
    ) {
      const mod = tokens[i + 2].value;
      if (
        mod === "@modelcontextprotocol/sdk" ||
        mod.startsWith("@modelcontextprotocol/sdk/")
      ) {
        hasMcpSdk = true;
      }
    }

    // Stdio indicators
    if (t.type === "ident" && t.value === "StdioServerTransport") {
      hasStdioTransport = true;
    }
    if (t.type === "ident" && t.value === "McpServer") {
      hasMcpSdk = true;
    }
    if (
      t.type === "ident" &&
      t.value === "process" &&
      isDotAt(tokens, i + 1) &&
      tokens[i + 2]?.type === "ident" &&
      tokens[i + 2].value === "stdin"
    ) {
      hasProcessStdin = true;
    }

    // Stdin teardown handler: (process.)?stdin?.(on|once|addListener|addEventListener)?.("end"|"close", ...)
    if (
      t.type === "ident" &&
      t.value === "stdin" &&
      isDotAt(tokens, i + 1) &&
      tokens[i + 2]?.type === "ident" &&
      (tokens[i + 2].value === "on" ||
        tokens[i + 2].value === "once" ||
        tokens[i + 2].value === "addListener" ||
        tokens[i + 2].value === "addEventListener")
    ) {
      const tdParen = callParenAt(tokens, i + 3);
      if (
        tdParen !== -1 &&
        tokens[tdParen + 1]?.type === "string" &&
        (tokens[tdParen + 1].value === "end" || tokens[tdParen + 1].value === "close")
      ) {
        hasStdinTeardown = true;
      }
    }

    // HTTP server creation indicators
    if (serverLine === null && t.type === "ident") {
      if (
        t.value === "createServer" &&
        tokens[i + 1]?.type === "punct" &&
        tokens[i + 1].value === "("
      ) {
        serverLine = t.line;
      } else if (
        HTTP_SERVER_IDENTS.has(t.value) &&
        tokens[i + 1]?.type === "punct" &&
        tokens[i + 1].value === "("
      ) {
        serverLine = t.line;
      }
    }

    // Listen line indicator (for stdio shutdown check)
    if (listenLine === null && t.type === "ident") {
      if (
        t.value === "createServer" &&
        tokens[i + 1]?.type === "punct" &&
        tokens[i + 1].value === "("
      ) {
        listenLine = t.line;
      } else if (
        t.value === "listen" &&
        isDotAt(tokens, i - 1) &&
        callParenAt(tokens, i + 1) !== -1
      ) {
        listenLine = t.line;
      }
    }

    // Origin / Host header guards (strictly non-comment code)
    if (t.type === "ident") {
      const low = t.value.toLowerCase();
      if (GUARD_IDENTS.has(low)) {
        hasOriginHostGuard = true;
      }
      if (low === "headers") {
        // headers.origin / headers?.origin / headers.host / headers?.host
        if (
          isDotAt(tokens, i + 1) &&
          tokens[i + 2]?.type === "ident" &&
          (tokens[i + 2].value.toLowerCase() === "origin" ||
            tokens[i + 2].value.toLowerCase() === "host")
        ) {
          hasOriginHostGuard = true;
        }
        // headers["origin"] / headers?.["origin"] / headers["host"] / headers?.["host"]
        const brIdx =
          tokens[i + 1]?.type === "punct" && tokens[i + 1].value === "["
            ? i + 1
            : tokens[i + 1]?.type === "punct" &&
              tokens[i + 1].value === "?." &&
              tokens[i + 2]?.type === "punct" &&
              tokens[i + 2].value === "["
            ? i + 2
            : -1;
        if (
          brIdx !== -1 &&
          tokens[brIdx + 1]?.type === "string" &&
          (tokens[brIdx + 1].value.toLowerCase() === "origin" ||
            tokens[brIdx + 1].value.toLowerCase() === "host") &&
          tokens[brIdx + 2]?.value === "]"
        ) {
          hasOriginHostGuard = true;
        }
        // headers.get("origin") / headers?.get?.("origin") / headers.get("host")
        if (
          isDotAt(tokens, i + 1) &&
          tokens[i + 2]?.type === "ident" &&
          tokens[i + 2].value === "get"
        ) {
          const gpIdx = callParenAt(tokens, i + 3);
          if (
            gpIdx !== -1 &&
            tokens[gpIdx + 1]?.type === "string" &&
            (tokens[gpIdx + 1].value.toLowerCase() === "origin" ||
              tokens[gpIdx + 1].value.toLowerCase() === "host")
          ) {
            hasOriginHostGuard = true;
          }
        }
      }

      // Origin/Host validation explicitly disabled
      if (
        low === "enablednsrebindingprotection" &&
        (tokens[i + 1]?.value === ":" || tokens[i + 1]?.value === "=") &&
        tokens[i + 2]?.type === "ident" &&
        (tokens[i + 2].value === "false" || boolBindings.get(tokens[i + 2].value) === false)
      ) {
        const afterD = tokens[i + 3];
        const dCont =
          (afterD?.type === "punct" && ASI_CONTINUATION_PUNCTS.has(afterD.value)) ||
          (afterD?.type === "ident" && ASI_CONTINUATION_KEYWORDS.has(afterD.value));
        if (!dCont) originDisabled = true;
      }
      if (
        DISABLED_ORIGIN_IDENTS.has(low) &&
        (tokens[i + 1]?.value === ":" || tokens[i + 1]?.value === "=")
      ) {
        const val = tokens[i + 2];
        const valStr =
          val?.type === "string"
            ? val.value
            : val?.type === "ident" && stringBindings.has(val.value)
            ? stringBindings.get(val.value)
            : null;
        if (valStr !== null && valStr.trim() === "*") {
          originDisabled = true;
        } else if (val?.type === "punct" && val.value === "[") {
          const arrEnd = getMatchingDelims(tokens)[i + 2];
          if (arrEnd !== -1) {
            originDisabledArraySpans.push([i + 3, arrEnd]);
          }
        }
      }
    }
  }

  // Precompute wildcard "*" token positions + paren/delim helpers once in O(n)
  const matchMap = getMatchingDelims(tokens);
  const nextNonParen = new Int32Array(n + 1);
  nextNonParen[n] = n;
  for (let idx = n - 1; idx >= 0; idx -= 1) {
    nextNonParen[idx] =
      tokens[idx]?.type === "punct" && tokens[idx].value === "("
        ? nextNonParen[idx + 1]
        : idx;
  }
  const enclosingOpenParen = new Int32Array(n);
  enclosingOpenParen.fill(-1);
  const openParenStack = [];
  for (let idx = 0; idx < n; idx += 1) {
    const tk = tokens[idx];
    if (tk.type === "punct") {
      if (tk.value === "(") openParenStack.push(idx);
      else if (tk.value === ")" && openParenStack.length > 0) openParenStack.pop();
    }
    enclosingOpenParen[idx] = openParenStack.length > 0 ? openParenStack[openParenStack.length - 1] : -1;
  }
  // Memoize nearest enclosing call-arg `(` reachable via `,`/`(` chains (O(1) amortized).
  const enclosingCallArgChain = new Int32Array(n);
  enclosingCallArgChain.fill(-2);
  const _findCallArgRoot = (startOpen) => {
    const visited = [];
    let cur = startOpen;
    let res = -1;
    while (cur >= 0) {
      const cached = enclosingCallArgChain[cur];
      if (cached !== -2) {
        res = cached;
        break;
      }
      visited.push(cur);
      const prevT = cur > 0 ? tokens[cur - 1] : null;
      if (prevT?.type === "punct" && (prevT.value === "," || prevT.value === "(")) {
        cur = enclosingOpenParen[cur - 1];
        continue;
      }
      res = cur;
      break;
    }
    for (let vi = 0; vi < visited.length; vi += 1) {
      enclosingCallArgChain[visited[vi]] = res;
    }
    return res;
  };
  const starIndices = [];
  for (let idx = 0; idx < n; idx += 1) {
    const ek = tokens[idx];
    const ekStr =
      ek.type === "string"
        ? ek.value
        : ek.type === "ident" && stringBindings.has(ek.value)
        ? stringBindings.get(ek.value)
        : null;
    if (ekStr !== null && ekStr.trim() === "*") {
      starIndices.push(idx);
    }
  }
  const hasStarInRange = (lo, hi) => {
    let l = 0;
    let r = starIndices.length;
    while (l < r) {
      const m = (l + r) >> 1;
      if (starIndices[m] < lo) l = m + 1;
      else r = m;
    }
    return l < starIndices.length && starIndices[l] < hi;
  };
  for (const [lo, hi] of originDisabledArraySpans) {
    if (hasStarInRange(lo, hi)) {
      originDisabled = true;
      break;
    }
  }
  // Pass 2: Inspect calls & host options using collected bindings
  const usedWildcardVars = new Set();
  const declaredWildcardVars = [];

  for (let i = 0; i < n; i += 1) {
    const t = tokens[i];
    if (t.type === "string") {
      const lowKey = t.value.toLowerCase();
      const prevStr = tokens[i - 1];
      if (
        (lowKey === "host" || lowKey === "hostname") &&
        prevStr?.type === "punct" &&
        (prevStr.value === "{" || prevStr.value === ",") &&
        tokens[i + 1]?.type === "punct" &&
        tokens[i + 1].value === ":"
      ) {
        const valTok = tokens[i + 2];
        const afterVal = tokens[i + 3];
        const valContinued =
          (afterVal?.type === "punct" && ASI_CONTINUATION_PUNCTS.has(afterVal.value)) ||
          (afterVal?.type === "ident" && ASI_CONTINUATION_KEYWORDS.has(afterVal.value));
        const resolved = valContinued
          ? null
          : valTok?.type === "string"
          ? valTok.value
          : valTok?.type === "ident" && stringBindings.has(valTok.value)
          ? stringBindings.get(valTok.value)
          : null;
        if (resolved !== null && isWildcardHost(resolved, false)) {
          if (valTok?.type === "ident" && stringBindings.has(valTok.value)) {
            usedWildcardVars.add(valTok.value);
          }
          addFinding(
            "ERROR",
            "MCP_WILDCARD_BIND_OR_MISSING_ORIGIN",
            `Local server binds wildcard address (${resolved}) instead of 127.0.0.1/localhost`,
            t.line
          );
        }
      }
      continue;
    }
    // 0. Inline (await import("child_process"|"vm")).fn(...) or ["fn"](...)
    if (t.type === "punct" && t.value === "(") {
      const _dynBr = (endIdx) => {
        const bo =
          tokens[endIdx]?.type === "punct" && tokens[endIdx].value === "["
            ? endIdx
            : tokens[endIdx]?.type === "punct" &&
              tokens[endIdx].value === "?." &&
              tokens[endIdx + 1]?.type === "punct" &&
              tokens[endIdx + 1].value === "["
            ? endIdx + 1
            : -1;
        if (bo === -1 || tokens[bo + 2]?.type !== "punct" || tokens[bo + 2].value !== "]") return null;
        const kt = tokens[bo + 1];
        const prop = kt?.type === "string" ? kt.value : kt?.type === "ident" && stringBindings.has(kt.value) ? stringBindings.get(kt.value) : null;
        return prop !== null ? { prop, afterIdx: bo + 3 } : null;
      };
      const cpEnd = matchDynamicImportEnd(tokens, i, "child_process", nextNonParen);
      if (cpEnd !== -1) {
        const dotFn = isDotAt(tokens, cpEnd) && tokens[cpEnd + 1]?.type === "ident" ? { prop: tokens[cpEnd + 1].value, afterIdx: cpEnd + 2 } : _dynBr(cpEnd);
        if (dotFn && CP_ALL_FNS.has(dotFn.prop)) {
          const pIdx = callParenAt(tokens, dotFn.afterIdx);
          if (pIdx !== -1) {
            const endP = matchCallEnd(tokens, pIdx);
            if (CP_EXEC_FNS.has(dotFn.prop)) {
              addFinding("ERROR", "MCP_SHELL_EXEC_FROM_ARGS", `JS/TS calls import('child_process').${dotFn.prop}()`, t.line);
            } else if (CP_SPAWN_FNS.has(dotFn.prop) && endP !== -1) {
              for (const arg of splitTopLevelArgs(tokens, pIdx, endP).slice(1)) {
                if (objectArgHasTrueProp(arg, "shell", boolBindings, stringBindings)) {
                  addFinding("ERROR", "MCP_SHELL_EXEC_FROM_ARGS", `JS/TS calls import('child_process').${dotFn.prop}() with shell: true`, t.line);
                  break;
                }
              }
            }
          }
        }
      }
      const vmEnd = matchDynamicImportEnd(tokens, i, "vm", nextNonParen);
      if (vmEnd !== -1) {
        const dotFn = isDotAt(tokens, vmEnd) && tokens[vmEnd + 1]?.type === "ident" ? { prop: tokens[vmEnd + 1].value, afterIdx: vmEnd + 2 } : _dynBr(vmEnd);
        if (dotFn && VM_RUN_FNS.has(dotFn.prop) && callParenAt(tokens, dotFn.afterIdx) !== -1) {
          addFinding("ERROR", "MCP_SHELL_EXEC_FROM_ARGS", `JS/TS calls import('vm').${dotFn.prop}()`, t.line);
        }
      }
      continue;
    }
    if (t.type !== "ident") continue;

    const prevIsDot = isDotAt(tokens, i - 1);
    const callP = callParenAt(tokens, i + 1);
    const nextIsParen = callP !== -1;

    // 1. Aliased / direct child_process calls
    if (!prevIsDot && nextIsParen && cpFnBindings.has(t.value)) {
      const canonical = cpFnBindings.get(t.value);
      const endP = matchCallEnd(tokens, callP);
      if (CP_EXEC_FNS.has(canonical)) {
        addFinding(
          "ERROR",
          "MCP_SHELL_EXEC_FROM_ARGS",
          `JS/TS calls child_process.${canonical} via '${t.value}()'`,
          t.line
        );
      } else if (CP_SPAWN_FNS.has(canonical) && endP !== -1) {
        const args = splitTopLevelArgs(tokens, callP, endP);
        for (const arg of args.slice(1)) {
          if (objectArgHasTrueProp(arg, "shell", boolBindings, stringBindings)) {
            addFinding(
              "ERROR",
              "MCP_SHELL_EXEC_FROM_ARGS",
              `JS/TS calls child_process.${canonical} via '${t.value}()' with shell: true`,
              t.line
            );
            break;
          }
        }
      }
    }

    // 2. Member child_process calls: cp.exec(...) / cp.spawn(..., { shell: true })
    if (
      cpModules.has(t.value) &&
      isDotAt(tokens, i + 1) &&
      tokens[i + 2]?.type === "ident" &&
      CP_ALL_FNS.has(tokens[i + 2].value)
    ) {
      const fnName = tokens[i + 2].value;
      const mCallP = callParenAt(tokens, i + 3);
      if (mCallP !== -1) {
        const endP = matchCallEnd(tokens, mCallP);
        if (CP_EXEC_FNS.has(fnName)) {
          addFinding(
            "ERROR",
            "MCP_SHELL_EXEC_FROM_ARGS",
            `JS/TS calls ${t.value}.${fnName}()`,
            t.line
          );
        } else if (CP_SPAWN_FNS.has(fnName) && endP !== -1) {
          const args = splitTopLevelArgs(tokens, mCallP, endP);
          for (const arg of args.slice(1)) {
            if (objectArgHasTrueProp(arg, "shell", boolBindings, stringBindings)) {
              addFinding(
                "ERROR",
                "MCP_SHELL_EXEC_FROM_ARGS",
                `JS/TS calls ${t.value}.${fnName}() with shell: true`,
                t.line
              );
              break;
            }
          }
        }
      }
    }

    // 3. Inline require("child_process"|"vm").fn(...) / ?.fn(...) / ?.fn?.(...)
    if (
      isRequireCall(tokens, i, "child_process") &&
      isDotAt(tokens, i + 4) &&
      tokens[i + 5]?.type === "ident" &&
      CP_ALL_FNS.has(tokens[i + 5].value)
    ) {
      const fnName = tokens[i + 5].value;
      const rCallP = callParenAt(tokens, i + 6);
      if (rCallP !== -1) {
        const endP = matchCallEnd(tokens, rCallP);
        if (CP_EXEC_FNS.has(fnName)) {
          addFinding(
            "ERROR",
            "MCP_SHELL_EXEC_FROM_ARGS",
            `JS/TS calls require('child_process').${fnName}()`,
            t.line
          );
        } else if (CP_SPAWN_FNS.has(fnName) && endP !== -1) {
          const args = splitTopLevelArgs(tokens, rCallP, endP);
          for (const arg of args.slice(1)) {
            if (objectArgHasTrueProp(arg, "shell", boolBindings, stringBindings)) {
              addFinding(
                "ERROR",
                "MCP_SHELL_EXEC_FROM_ARGS",
                `JS/TS calls require('child_process').${fnName}() with shell: true`,
                t.line
              );
              break;
            }
          }
        }
      }
    }
    if (
      isRequireCall(tokens, i, "vm") &&
      isDotAt(tokens, i + 4) &&
      tokens[i + 5]?.type === "ident" &&
      VM_RUN_FNS.has(tokens[i + 5].value) &&
      callParenAt(tokens, i + 6) !== -1
    ) {
      addFinding(
        "ERROR",
        "MCP_SHELL_EXEC_FROM_ARGS",
        `JS/TS calls require('vm').${tokens[i + 5].value}()`,
        t.line
      );
    }

    // 4. eval(...) / eval?.(...) / (eval)(...) / globalThis.eval(...) / (0, eval)(...) / (0, (globalThis.eval))(...)
    let evalOpenStart = i;
    const isGlobalEval =
      prevIsDot &&
      tokens[i - 2]?.type === "ident" &&
      (tokens[i - 2].value === "globalThis" || tokens[i - 2].value === "global");
    if (isGlobalEval) evalOpenStart = i - 2;
    let evalLeftParens = 0;
    while (tokens[evalOpenStart - 1]?.type === "punct" && tokens[evalOpenStart - 1].value === "(") {
      evalOpenStart -= 1;
      evalLeftParens += 1;
    }
    let indirectClose = i + 1;
    while (tokens[indirectClose]?.type === "punct" && tokens[indirectClose].value === ")") {
      indirectClose += 1;
    }
    const afterParenCall = indirectClose > i + 1 ? callParenAt(tokens, indirectClose) : -1;

    // Check whether an opening `(` at `openIdx` is a function-call argument list (e.g. `foo(eval)(x)`).
    const _isCallArgOpen = (openIdx) => {
      if (openIdx < 0) return true;
      const beforeOpen = openIdx > 0 ? tokens[openIdx - 1] : null;
      if (beforeOpen === null) return false;
      if (beforeOpen.type === "ident") {
        return !EXPR_PREFIX_KEYWORDS.has(beforeOpen.value);
      }
      if (beforeOpen.type === "punct" && beforeOpen.value === ")") {
        // Control-flow header `if (cond) (0, eval)(x)` / `while (cond) (eval)(x)` is NOT a call expression.
        const hdrOpen = _findEnclosingOpenParen(openIdx - 2);
        if (hdrOpen > 0 && tokens[hdrOpen - 1]?.type === "ident") {
          const kw = tokens[hdrOpen - 1].value;
          if (kw === "if" || kw === "while" || kw === "for" || kw === "with") {
            return false;
          }
        }
        return true;
      }
      return (
        beforeOpen.type === "punct" &&
        (beforeOpen.value === "]" || beforeOpen.value === "?.")
      );
    };

    const _findEnclosingOpenParen = (fromIdx) => {
      if (fromIdx < 0 || fromIdx >= n) return -1;
      return enclosingOpenParen[fromIdx];
    };

    // Check whether `callEndIdx` falls past the matching `)` of a call-arg list at `openIdx`
    // (distinguishes `foo((eval))(x)` [arg passed] from `foo((eval)(x))` [actually called!]).
    const _callOutsideArgList = (openIdx, callIdx) => {
      if (openIdx < 0 || !_isCallArgOpen(openIdx)) return false;
      const closeIdx = matchMap[openIdx];
      return closeIdx !== -1 && callIdx > closeIdx;
    };

    let isDirectOrParenEval =
      t.value === "eval" && (!prevIsDot || isGlobalEval) && nextIsParen;
    if (
      !isDirectOrParenEval &&
      t.value === "eval" &&
      (!prevIsDot || isGlobalEval) &&
      evalLeftParens > 0 &&
      afterParenCall !== -1
    ) {
      let outerOpen = _findEnclosingOpenParen(i - (isGlobalEval ? 3 : 1));
      let isArg = _callOutsideArgList(outerOpen, afterParenCall);
      if (!isArg && outerOpen >= 0) {
        const rootOpen = _findCallArgRoot(outerOpen);
        if (rootOpen !== outerOpen) {
          isArg = _callOutsideArgList(rootOpen, afterParenCall);
        }
      }
      if (!isArg) {
        isDirectOrParenEval = true;
      }
    }

    let isIndirectEval = false;
    if (
      t.value === "eval" &&
      (!prevIsDot || isGlobalEval) &&
      tokens[evalOpenStart - 1]?.type === "punct" &&
      tokens[evalOpenStart - 1].value === "," &&
      afterParenCall !== -1
    ) {
      let commaOpen = _findEnclosingOpenParen(evalOpenStart - 2);
      let isArg = _callOutsideArgList(commaOpen, afterParenCall);
      if (!isArg && commaOpen >= 0) {
        const rootOpen = _findCallArgRoot(commaOpen);
        if (rootOpen !== commaOpen) {
          isArg = _callOutsideArgList(rootOpen, afterParenCall);
        }
      }
      isIndirectEval = !isArg;
    }
    if (isDirectOrParenEval || isIndirectEval) {
      addFinding(
        "ERROR",
        "MCP_SHELL_EXEC_FROM_ARGS",
        "JS/TS calls dynamic eval()",
        t.line
      );
    }

    // 4b. Bracket access sinks: cp["exec"](...), cp?.["exec"](...), globalThis["eval"|"Function"](...),
    //     vm["runInNewContext"](...), inline require("child_process")["exec"](...)
    const brOpen =
      tokens[i + 1]?.type === "punct" && tokens[i + 1].value === "["
        ? i + 1
        : tokens[i + 1]?.type === "punct" &&
          tokens[i + 1].value === "?." &&
          tokens[i + 2]?.type === "punct" &&
          tokens[i + 2].value === "["
        ? i + 2
        : -1;
    if (brOpen !== -1 && tokens[brOpen + 2]?.type === "punct" && tokens[brOpen + 2].value === "]") {
      const keyTok = tokens[brOpen + 1];
      const prop =
        keyTok?.type === "string"
          ? keyTok.value
          : keyTok?.type === "ident" && stringBindings.has(keyTok.value)
          ? stringBindings.get(keyTok.value)
          : null;
      const bCallP = prop !== null ? callParenAt(tokens, brOpen + 3) : -1;
      if (bCallP !== -1) {
        if ((t.value === "globalThis" || t.value === "global") && (prop === "eval" || prop === "Function")) {
          addFinding("ERROR", "MCP_SHELL_EXEC_FROM_ARGS", `JS/TS calls ${t.value}["${prop}"]()`, t.line);
        } else if (cpModules.has(t.value) && CP_ALL_FNS.has(prop)) {
          const endP = matchCallEnd(tokens, bCallP);
          if (CP_EXEC_FNS.has(prop)) {
            addFinding("ERROR", "MCP_SHELL_EXEC_FROM_ARGS", `JS/TS calls ${t.value}["${prop}"]()`, t.line);
          } else if (CP_SPAWN_FNS.has(prop) && endP !== -1) {
            for (const arg of splitTopLevelArgs(tokens, bCallP, endP).slice(1)) {
              if (objectArgHasTrueProp(arg, "shell", boolBindings, stringBindings)) {
                addFinding("ERROR", "MCP_SHELL_EXEC_FROM_ARGS", `JS/TS calls ${t.value}["${prop}"]() with shell: true`, t.line);
                break;
              }
            }
          }
        } else if ((vmModules.has(t.value) || t.value === "vm") && VM_RUN_FNS.has(prop)) {
          addFinding("ERROR", "MCP_SHELL_EXEC_FROM_ARGS", `JS/TS calls ${t.value}["${prop}"]()`, t.line);
        }
      }
    }
    const _inlineReqBr = (idxR) => {
      const bo =
        tokens[idxR + 4]?.type === "punct" && tokens[idxR + 4].value === "["
          ? idxR + 4
          : tokens[idxR + 4]?.type === "punct" &&
            tokens[idxR + 4].value === "?." &&
            tokens[idxR + 5]?.type === "punct" &&
            tokens[idxR + 5].value === "["
          ? idxR + 5
          : -1;
      if (bo === -1 || tokens[bo + 2]?.type !== "punct" || tokens[bo + 2].value !== "]") return null;
      const kt = tokens[bo + 1];
      const prop = kt?.type === "string" ? kt.value : kt?.type === "ident" && stringBindings.has(kt.value) ? stringBindings.get(kt.value) : null;
      return prop !== null ? { prop, afterIdx: bo + 3 } : null;
    };
    if (isRequireCall(tokens, i, "child_process")) {
      const br = _inlineReqBr(i);
      if (br && CP_ALL_FNS.has(br.prop)) {
        const rCallP = callParenAt(tokens, br.afterIdx);
        if (rCallP !== -1) {
          const endP = matchCallEnd(tokens, rCallP);
          if (CP_EXEC_FNS.has(br.prop)) {
            addFinding("ERROR", "MCP_SHELL_EXEC_FROM_ARGS", `JS/TS calls require('child_process')["${br.prop}"]()`, t.line);
          } else if (CP_SPAWN_FNS.has(br.prop) && endP !== -1) {
            for (const arg of splitTopLevelArgs(tokens, rCallP, endP).slice(1)) {
              if (objectArgHasTrueProp(arg, "shell", boolBindings, stringBindings)) {
                addFinding("ERROR", "MCP_SHELL_EXEC_FROM_ARGS", `JS/TS calls require('child_process')["${br.prop}"]() with shell: true`, t.line);
                break;
              }
            }
          }
        }
      }
    }
    if (isRequireCall(tokens, i, "vm")) {
      const br = _inlineReqBr(i);
      if (br && VM_RUN_FNS.has(br.prop) && callParenAt(tokens, br.afterIdx) !== -1) {
        addFinding("ERROR", "MCP_SHELL_EXEC_FROM_ARGS", `JS/TS calls require('vm')["${br.prop}"]()`, t.line);
      }
    }

    // 5. new Function(...) / Function(...) / new globalThis.Function(...)
    if (
      t.value === "Function" &&
      nextIsParen &&
      (!prevIsDot ||
        (tokens[i - 2]?.type === "ident" &&
          (tokens[i - 2].value === "globalThis" || tokens[i - 2].value === "global")))
    ) {
      addFinding(
        "ERROR",
        "MCP_SHELL_EXEC_FROM_ARGS",
        "JS/TS constructs dynamic code via Function()",
        t.line
      );
    }

    // 6. vm.runIn*(...) / vm?.runIn*(...) / ?.runIn*?.(...) and aliased runIn*
    if (!prevIsDot && nextIsParen && vmFnBindings.has(t.value)) {
      addFinding(
        "ERROR",
        "MCP_SHELL_EXEC_FROM_ARGS",
        `JS/TS calls vm.${vmFnBindings.get(t.value)} via '${t.value}()'`,
        t.line
      );
    }
    if (
      (vmModules.has(t.value) || t.value === "vm") &&
      isDotAt(tokens, i + 1) &&
      tokens[i + 2]?.type === "ident" &&
      VM_RUN_FNS.has(tokens[i + 2].value) &&
      callParenAt(tokens, i + 3) !== -1
    ) {
      addFinding(
        "ERROR",
        "MCP_SHELL_EXEC_FROM_ARGS",
        `JS/TS calls ${t.value}.${tokens[i + 2].value}()`,
        t.line
      );
    }

    // 7. server.listen(port, host) / server.listen?.({ host })
    if (t.value === "listen" && prevIsDot && nextIsParen) {
      const endP = matchCallEnd(tokens, callP);
      if (endP !== -1) {
        const args = splitTopLevelArgs(tokens, callP, endP);
        // Check options object in first arg: listen({ port, host })
        if (args.length >= 1) {
          const optHost = objectArgHostProp(args[0], stringBindings);
          if (optHost && isWildcardHost(optHost.value, true)) {
            if (optHost.varName) usedWildcardVars.add(optHost.varName);
            addFinding(
              "ERROR",
              "MCP_WILDCARD_BIND_OR_MISSING_ORIGIN",
              `Local server binds wildcard address (${optHost.value || '""'}) instead of 127.0.0.1/localhost`,
              optHost.line
            );
          }
        }
        // Check positional host arg: listen(port, host, ...)
        if (args.length >= 2) {
          const hostVal = resolveStringArg(args[1], stringBindings);
          if (hostVal !== null && isWildcardHost(hostVal, true)) {
            if (args[1][0]?.type === "ident") {
              usedWildcardVars.add(args[1][0].value);
            }
            addFinding(
              "ERROR",
              "MCP_WILDCARD_BIND_OR_MISSING_ORIGIN",
              `Local server binds wildcard address (${hostVal || '""'}) instead of 127.0.0.1/localhost`,
              args[1][0]?.line ?? t.line
            );
          }
        }
      }
    }

    // 8. Object literal property / assignment host/hostname: <wildcard literal or binding>
    const low = t.value.toLowerCase();
    const prevValTok = tokens[i - 1];
    let assignIdx = i + 1;
    if (
      (low === "host" || low === "hostname") &&
      prevValTok?.type === "ident" &&
      (prevValTok.value === "const" || prevValTok.value === "let" || prevValTok.value === "var") &&
      tokens[assignIdx]?.type === "punct" &&
      tokens[assignIdx].value === ":"
    ) {
      assignIdx = skipTypeAnnotation(tokens, assignIdx);
    }
    const isColonProp =
      assignIdx === i + 1 &&
      tokens[i + 1]?.type === "punct" &&
      tokens[i + 1].value === ":" &&
      prevValTok?.type === "punct" &&
      (prevValTok.value === "{" || prevValTok.value === ",");
    const isAssignProp =
      tokens[assignIdx]?.type === "punct" &&
      tokens[assignIdx].value === "=" &&
      prevValTok?.value !== "?";
    if ((low === "host" || low === "hostname") && (isColonProp || isAssignProp)) {
      const valTok = tokens[assignIdx + 1];
      let resolved = null;
      const afterVal = tokens[assignIdx + 2];
      const valContinued =
        (afterVal?.type === "punct" && ASI_CONTINUATION_PUNCTS.has(afterVal.value)) ||
        (afterVal?.type === "ident" && ASI_CONTINUATION_KEYWORDS.has(afterVal.value));
      if (valTok?.type === "string" && !valContinued) {
        resolved = valTok.value;
      } else if (
        valTok?.type === "ident" &&
        stringBindings.has(valTok.value) &&
        !valContinued
      ) {
        resolved = stringBindings.get(valTok.value);
      }
      if (resolved !== null && isWildcardHost(resolved, false)) {
        const prevTok = tokens[i - 1];
        const isDecl =
          tokens[assignIdx].value === "=" &&
          prevTok?.type === "ident" &&
          (prevTok.value === "const" ||
            prevTok.value === "let" ||
            prevTok.value === "var");
        if (isDecl) {
          declaredWildcardVars.push({
            name: t.value,
            value: resolved,
            line: t.line,
          });
        } else {
          if (valTok?.type === "ident" && stringBindings.has(valTok.value)) {
            usedWildcardVars.add(valTok.value);
          }
          addFinding(
            "ERROR",
            "MCP_WILDCARD_BIND_OR_MISSING_ORIGIN",
            `Local server binds wildcard address (${resolved}) instead of 127.0.0.1/localhost`,
            t.line
          );
        }
      }
    }
  }

  for (const decl of declaredWildcardVars) {
    if (!usedWildcardVars.has(decl.name)) {
      addFinding(
        "ERROR",
        "MCP_WILDCARD_BIND_OR_MISSING_ORIGIN",
        `Local server binds wildcard address (${decl.value}) instead of 127.0.0.1/localhost`,
        decl.line
      );
    }
  }

  // Pass 3: HTTP server missing Origin/Host guard
  if (serverLine !== null && (!hasOriginHostGuard || originDisabled)) {
    addFinding(
      "WARNING",
      "MCP_WILDCARD_BIND_OR_MISSING_ORIGIN",
      "Local HTTP/SSE server lacks Origin/Host header validation (DNS-rebinding risk)",
      serverLine
    );
  }

  // Pass 4: Stdio MCP server spawning HTTP listener without stdin end/close teardown
  if (
    (hasStdioTransport || (hasProcessStdin && hasMcpSdk)) &&
    listenLine !== null &&
    !hasStdinTeardown
  ) {
    addFinding(
      "WARNING",
      "MCP_STDIO_NO_CLEAN_SHUTDOWN",
      "Node stdio MCP server spawns HTTP listener without process.stdin end/close teardown handler",
      listenLine
    );
  }

  return findings;
}

function checkJsSyntaxInProcess(src, filePath, ext) {
  if (ext !== ".js" && ext !== ".cjs") {
    return { checked: false, fallback: true, error: null };
  }
  try {
    // Compile only (never executes code)
    new vm.Script(src, { filename: filePath || "<stdin>" });
    return { checked: true, fallback: false, error: null };
  } catch (err) {
    const msg = String(err && err.message ? err.message : err);
    // ESM syntax or syntax error: fall back to `node --check` for exact diagnostics
    return { checked: false, fallback: true, error: msg };
  }
}

function main() {
  const argv = process.argv.slice(2);
  if (argv.includes("--batch")) {
    const raw = fs.readFileSync(0, "utf8");
    const req = JSON.parse(raw);
    const items = Array.isArray(req && req.items) ? req.items : [];
    const results = [];
    for (const item of items) {
      if (!item || typeof item !== "object") continue;
      const id = item.id;
      const ext = typeof item.ext === "string" ? item.ext : ".js";
      const filePath = typeof item.path === "string" ? item.path : "";
      const src = typeof item.text === "string" ? item.text : (filePath ? fs.readFileSync(filePath, "utf8") : "");
      const outItem = { id };
      if (item.run_ast) {
        outItem.findings = analyze(src);
      }
      if (item.check_syntax) {
        outItem.syntax = checkJsSyntaxInProcess(src, filePath, ext);
      }
      results.push(outItem);
    }
    process.stdout.write(JSON.stringify({ ok: true, results }) + "\n");
    return;
  }

  let ext = ".js";
  let filePath = null;
  for (let i = 0; i < argv.length; i += 1) {
    if (argv[i] === "--ext" && i + 1 < argv.length) {
      ext = argv[i + 1];
      i += 1;
    } else if (argv[i] === "--file" && i + 1 < argv.length) {
      filePath = argv[i + 1];
      i += 1;
    } else if (!argv[i].startsWith("-") && filePath === null) {
      filePath = argv[i];
    }
  }

  let src = "";
  if (filePath) {
    src = fs.readFileSync(filePath, "utf8");
  } else {
    src = fs.readFileSync(0, "utf8");
  }

  const findings = analyze(src);
  process.stdout.write(JSON.stringify({ ok: true, ext, findings }) + "\n");
}

main();
