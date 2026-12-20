/**
 * Hostile-input-hardened RFC 8259 JSON parser with exact source tracking.
 *
 * Why write our own lexer/parser instead of calling JSON.parse()?
 * 1. JSON.parse() silently overwrites duplicate object keys ("last key wins"),
 *    enabling parser-differential bypasses where a validator reads key #1 and
 *    a downstream consumer reads key #2.
 * 2. JSON.parse() creates own "__proto__" data properties or risks prototype
 *    confusion when merged downstream.
 * 3. JSON.parse() has no depth cap (stack overflow / DoS on deeply nested inputs)
 *    and no node-count cap.
 * 4. JSON.parse() accepts BiDi Trojan-Source characters (CVE-2021-42574) and
 *    lone UTF-16 surrogates without warning.
 * 5. JSON.parse() does not return RFC 6901 JSON Pointer -> (line, col) maps.
 */

import { joinPointer, utf8ByteLength, type Diagnostic, type ParseOptions } from './types.js';

export interface SourceLocation {
  readonly line: number;
  readonly column: number;
}

export interface SafeJsonResult {
  readonly ok: boolean;
  readonly value?: unknown;
  readonly diagnostics: readonly Diagnostic[];
  readonly locations: ReadonlyMap<string, SourceLocation>;
  readonly bytes: number;
  readonly maxDepthObserved: number;
  readonly nodeCount: number;
}

const DEFAULT_MAX_BYTES = 2 * 1024 * 1024; // 2 MiB
const DEFAULT_MAX_DEPTH = 64;
const DEFAULT_MAX_NODES = 100_000;

const PROTO_POLLUTION_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

/** BiDi control code points implicated in Trojan-Source spoofing (CVE-2021-42574). */
const BIDI_RE = /[\u202A-\u202E\u2066-\u2069\u200E\u200F\u061C]/;

class JsonLimitAbort extends Error {
  constructor(readonly diagnostic: Diagnostic) {
    super(diagnostic.message);
  }
}

export function parseSafeJson(input: string, options: ParseOptions = {}): SafeJsonResult {
  const maxBytes = options.maxBytes ?? DEFAULT_MAX_BYTES;
  const maxDepth = options.maxDepth ?? DEFAULT_MAX_DEPTH;
  const maxNodes = options.maxNodes ?? DEFAULT_MAX_NODES;
  const rejectBidi = options.rejectBidi ?? true;
  const rejectProto = options.rejectPrototypePollutionKeys ?? true;

  const diagnostics: Diagnostic[] = [];
  const locations = new Map<string, SourceLocation>();

  if (typeof input !== 'string') {
    diagnostics.push({
      code: 'JSON_NOT_STRING',
      severity: 'error',
      standard: 'safe-json',
      pointer: '',
      line: 1,
      column: 1,
      message: 'Input payload must be a UTF-8 string.',
    });
    return { ok: false, diagnostics, locations, bytes: 0, maxDepthObserved: 0, nodeCount: 0 };
  }

  const bytes = utf8ByteLength(input);
  if (bytes > maxBytes) {
    diagnostics.push({
      code: 'JSON_SIZE_LIMIT',
      severity: 'error',
      standard: 'safe-json',
      pointer: '',
      line: 1,
      column: 1,
      message: `Payload size (${bytes} bytes) exceeds maxBytes limit (${maxBytes} bytes).`,
    });
    return { ok: false, diagnostics, locations, bytes, maxDepthObserved: 0, nodeCount: 0 };
  }

  if (bytes === 0) {
    diagnostics.push({
      code: 'JSON_EMPTY',
      severity: 'error',
      standard: 'safe-json',
      pointer: '',
      line: 1,
      column: 1,
      message: 'Input payload is empty.',
    });
    return { ok: false, diagnostics, locations, bytes: 0, maxDepthObserved: 0, nodeCount: 0 };
  }

  // Strip-check UTF-8 BOM explicitly because RFC 8259 §8.1 forbids adding a BOM.
  let pos = 0;
  let line = 1;
  let col = 1;
  let depth = 0;
  let maxDepthObserved = 0;
  let nodeCount = 0;

  if (input.charCodeAt(0) === 0xfeff) {
    diagnostics.push({
      code: 'JSON_BOM_FORBIDDEN',
      severity: 'error',
      standard: 'safe-json',
      pointer: '',
      line: 1,
      column: 1,
      message: 'UTF-8 Byte Order Mark (BOM) is forbidden by RFC 8259 §8.1.',
    });
    pos = 1;
    col = 2;
  }

  const err = (code: string, pointer: string, message: string, l = line, c = col): Diagnostic => ({
    code,
    severity: 'error',
    standard: 'safe-json',
    pointer,
    line: l,
    column: c,
    message,
  });

  const advance = (): string => {
    const ch = input[pos++]!;
    if (ch === '\n') {
      line++;
      col = 1;
    } else {
      col++;
    }
    return ch;
  };

  const skipWhitespace = (): void => {
    while (pos < input.length) {
      const code = input.charCodeAt(pos);
      if (code === 0x20 || code === 0x09 || code === 0x0d || code === 0x0a) {
        advance();
      } else {
        break;
      }
    }
  };

  const countNode = (pointer: string): void => {
    nodeCount++;
    if (nodeCount > maxNodes) {
      throw new JsonLimitAbort(
        err('JSON_NODE_LIMIT', pointer, `Document exceeds maxNodes limit (${maxNodes}).`),
      );
    }
  };

  const checkBidi = (text: string, pointer: string, l: number, c: number): void => {
    if (rejectBidi && BIDI_RE.test(text)) {
      diagnostics.push(
        err(
          'JSON_BIDI_CONTROL',
          pointer,
          'String contains Unicode bidirectional control character (Trojan-Source risk, CVE-2021-42574).',
          l,
          c,
        ),
      );
    }
  };

  const parseHex4 = (pointer: string, l: number, c: number): number => {
    if (pos + 4 > input.length) {
      throw new JsonLimitAbort(err('JSON_BAD_UNICODE_ESCAPE', pointer, 'Truncated \\uXXXX escape.', l, c));
    }
    let val = 0;
    for (let i = 0; i < 4; i++) {
      const ch = input.charCodeAt(pos + i);
      val <<= 4;
      if (ch >= 0x30 && ch <= 0x39) val |= ch - 0x30;
      else if (ch >= 0x41 && ch <= 0x46) val |= ch - 0x41 + 10;
      else if (ch >= 0x61 && ch <= 0x66) val |= ch - 0x61 + 10;
      else {
        throw new JsonLimitAbort(
          err('JSON_BAD_UNICODE_ESCAPE', pointer, 'Invalid hex digit in \\uXXXX escape.', l, c),
        );
      }
    }
    pos += 4;
    col += 4;
    return val;
  };

  const parseString = (pointer: string): string => {
    const startLine = line;
    const startCol = col;
    advance(); // consume opening "
    let out = '';
    let hasLoneSurrogate = false;

    while (pos < input.length) {
      const ch = advance();
      const code = ch.charCodeAt(0);
      if (ch === '"') {
        if (hasLoneSurrogate) {
          diagnostics.push(
            err(
              'JSON_LONE_SURROGATE',
              pointer,
              'String contains an unpaired UTF-16 surrogate code unit.',
              startLine,
              startCol,
            ),
          );
        }
        checkBidi(out, pointer, startLine, startCol);
        return out;
      }
      if (code < 0x20) {
        throw new JsonLimitAbort(
          err(
            'JSON_UNESCAPED_CONTROL',
            pointer,
            `Unescaped control character (0x${code.toString(16).padStart(2, '0')}) inside string.`,
            line,
            col - 1,
          ),
        );
      }
      if (ch === '\\') {
        if (pos >= input.length) {
          throw new JsonLimitAbort(
            err('JSON_UNTERMINATED_ESCAPE', pointer, 'Unterminated escape sequence.', line, col),
          );
        }
        const esc = advance();
        switch (esc) {
          case '"':
            out += '"';
            break;
          case '\\':
            out += '\\';
            break;
          case '/':
            out += '/';
            break;
          case 'b':
            out += '\b';
            break;
          case 'f':
            out += '\f';
            break;
          case 'n':
            out += '\n';
            break;
          case 'r':
            out += '\r';
            break;
          case 't':
            out += '\t';
            break;
          case 'u': {
            const hi = parseHex4(pointer, line, col - 2);
            if (hi >= 0xd800 && hi <= 0xdbff) {
              if (input[pos] === '\\' && input[pos + 1] === 'u') {
                const savedPos = pos;
                const savedCol = col;
                pos += 2;
                col += 2;
                const lo = parseHex4(pointer, line, savedCol);
                if (lo >= 0xdc00 && lo <= 0xdfff) {
                  out += String.fromCharCode(hi, lo);
                } else {
                  // Roll back non-matching escape so it is processed normally.
                  pos = savedPos;
                  col = savedCol;
                  hasLoneSurrogate = true;
                  out += String.fromCharCode(hi);
                }
              } else {
                hasLoneSurrogate = true;
                out += String.fromCharCode(hi);
              }
            } else if (hi >= 0xdc00 && hi <= 0xdfff) {
              hasLoneSurrogate = true;
              out += String.fromCharCode(hi);
            } else {
              out += String.fromCharCode(hi);
            }
            break;
          }
          default:
            throw new JsonLimitAbort(
              err('JSON_INVALID_ESCAPE', pointer, `Invalid escape sequence "\\${esc}".`, line, col - 1),
            );
        }
      } else {
        if (code >= 0xd800 && code <= 0xdbff) {
          const next = input.charCodeAt(pos);
          if (next >= 0xdc00 && next <= 0xdfff) {
            out += ch + advance();
          } else {
            hasLoneSurrogate = true;
            out += ch;
          }
        } else if (code >= 0xdc00 && code <= 0xdfff) {
          hasLoneSurrogate = true;
          out += ch;
        } else {
          out += ch;
        }
      }
    }
    throw new JsonLimitAbort(
      err('JSON_UNTERMINATED_STRING', pointer, 'Unterminated string literal.', startLine, startCol),
    );
  };

  const parseNumber = (pointer: string): number => {
    const startPos = pos;
    const startLine = line;
    const startCol = col;

    if (input[pos] === '-') advance();
    if (pos >= input.length) {
      throw new JsonLimitAbort(err('JSON_INVALID_NUMBER', pointer, 'Incomplete number.', startLine, startCol));
    }
    if (input[pos] === '0') {
      advance();
      if (pos < input.length && input[pos]! >= '0' && input[pos]! <= '9') {
        throw new JsonLimitAbort(
          err('JSON_LEADING_ZERO', pointer, 'Leading zeros are forbidden in JSON numbers.', startLine, startCol),
        );
      }
    } else if (input[pos]! >= '1' && input[pos]! <= '9') {
      while (pos < input.length && input[pos]! >= '0' && input[pos]! <= '9') advance();
    } else {
      throw new JsonLimitAbort(
        err('JSON_INVALID_NUMBER', pointer, `Invalid number starting at "${input[pos]}".`, startLine, startCol),
      );
    }

    if (input[pos] === '.') {
      advance();
      if (pos >= input.length || input[pos]! < '0' || input[pos]! > '9') {
        throw new JsonLimitAbort(
          err('JSON_INVALID_NUMBER', pointer, 'Fraction requires at least one digit.', startLine, startCol),
        );
      }
      while (pos < input.length && input[pos]! >= '0' && input[pos]! <= '9') advance();
    }

    if (input[pos] === 'e' || input[pos] === 'E') {
      advance();
      if (input[pos] === '+' || input[pos] === '-') advance();
      if (pos >= input.length || input[pos]! < '0' || input[pos]! > '9') {
        throw new JsonLimitAbort(
          err('JSON_INVALID_NUMBER', pointer, 'Exponent requires at least one digit.', startLine, startCol),
        );
      }
      while (pos < input.length && input[pos]! >= '0' && input[pos]! <= '9') advance();
    }

    const raw = input.slice(startPos, pos);
    const num = Number(raw);
    if (!Number.isFinite(num)) {
      diagnostics.push(
        err('JSON_NUMBER_OVERFLOW', pointer, `Number "${raw}" overflows IEEE-754 double precision.`, startLine, startCol),
      );
    }
    return num;
  };

  const expectLiteral = (lit: string, pointer: string): void => {
    const startLine = line;
    const startCol = col;
    if (input.slice(pos, pos + lit.length) !== lit) {
      throw new JsonLimitAbort(
        err('JSON_INVALID_TOKEN', pointer, `Unexpected token; expected "${lit}".`, startLine, startCol),
      );
    }
    pos += lit.length;
    col += lit.length;
  };

  const parseValue = (pointer: string): unknown => {
    skipWhitespace();
    if (pos >= input.length) {
      throw new JsonLimitAbort(err('JSON_UNEXPECTED_EOF', pointer, 'Unexpected end of JSON input.'));
    }

    locations.set(pointer, { line, column: col });
    countNode(pointer);

    const ch = input[pos]!;
    if (ch === '{') return parseObject(pointer);
    if (ch === '[') return parseArray(pointer);
    if (ch === '"') return parseString(pointer);
    if (ch === '-' || (ch >= '0' && ch <= '9')) return parseNumber(pointer);
    if (ch === 't') {
      expectLiteral('true', pointer);
      return true;
    }
    if (ch === 'f') {
      expectLiteral('false', pointer);
      return false;
    }
    if (ch === 'n') {
      expectLiteral('null', pointer);
      return null;
    }
    throw new JsonLimitAbort(
      err('JSON_UNEXPECTED_CHAR', pointer, `Unexpected character "${ch}".`),
    );
  };

  const parseObject = (pointer: string): Record<string, unknown> => {
    depth++;
    if (depth > maxDepthObserved) maxDepthObserved = depth;
    if (depth > maxDepth) {
      throw new JsonLimitAbort(
        err('JSON_DEPTH_LIMIT', pointer, `Nesting depth (${depth}) exceeds maxDepth limit (${maxDepth}).`),
      );
    }

    advance(); // {
    skipWhitespace();
    // Use null-prototype object internally so "__proto__" never mutates Object.prototype.
    const obj: Record<string, unknown> = Object.create(null) as Record<string, unknown>;
    const seenKeys = new Set<string>();

    if (pos < input.length && input[pos] === '}') {
      advance();
      depth--;
      return obj;
    }

    while (true) {
      skipWhitespace();
      if (pos >= input.length || input[pos] !== '"') {
        throw new JsonLimitAbort(err('JSON_EXPECTED_KEY', pointer, 'Expected double-quoted object key.'));
      }
      const keyLine = line;
      const keyCol = col;
      const key = parseString(pointer);
      const childPtr = joinPointer(pointer, key);

      if (seenKeys.has(key)) {
        diagnostics.push(
          err(
            'JSON_DUPLICATE_KEY',
            childPtr,
            `Duplicate object key "${key}" detected (parser-differential hazard).`,
            keyLine,
            keyCol,
          ),
        );
      } else {
        seenKeys.add(key);
      }

      if (rejectProto && PROTO_POLLUTION_KEYS.has(key)) {
        diagnostics.push(
          err(
            'JSON_PROTOTYPE_POLLUTION_KEY',
            childPtr,
            `Forbidden key "${key}" rejected to prevent prototype pollution.`,
            keyLine,
            keyCol,
          ),
        );
      }

      skipWhitespace();
      if (pos >= input.length || input[pos] !== ':') {
        throw new JsonLimitAbort(err('JSON_EXPECTED_COLON', childPtr, 'Expected ":" after object key.'));
      }
      advance(); // :

      const val = parseValue(childPtr);
      obj[key] = val;

      skipWhitespace();
      if (pos >= input.length) {
        throw new JsonLimitAbort(err('JSON_UNTERMINATED_OBJECT', pointer, 'Unterminated JSON object.'));
      }
      if (input[pos] === '}') {
        advance();
        depth--;
        return obj;
      }
      if (input[pos] === ',') {
        advance();
        skipWhitespace();
        if (input[pos] === '}') {
          throw new JsonLimitAbort(err('JSON_TRAILING_COMMA', pointer, 'Trailing comma is forbidden in JSON objects.'));
        }
        continue;
      }
      throw new JsonLimitAbort(err('JSON_EXPECTED_COMMA_OR_BRACE', pointer, 'Expected "," or "}" in object.'));
    }
  };

  const parseArray = (pointer: string): unknown[] => {
    depth++;
    if (depth > maxDepthObserved) maxDepthObserved = depth;
    if (depth > maxDepth) {
      throw new JsonLimitAbort(
        err('JSON_DEPTH_LIMIT', pointer, `Nesting depth (${depth}) exceeds maxDepth limit (${maxDepth}).`),
      );
    }

    advance(); // [
    skipWhitespace();
    const arr: unknown[] = [];

    if (pos < input.length && input[pos] === ']') {
      advance();
      depth--;
      return arr;
    }

    let idx = 0;
    while (true) {
      const childPtr = joinPointer(pointer, idx);
      arr.push(parseValue(childPtr));
      idx++;

      skipWhitespace();
      if (pos >= input.length) {
        throw new JsonLimitAbort(err('JSON_UNTERMINATED_ARRAY', pointer, 'Unterminated JSON array.'));
      }
      if (input[pos] === ']') {
        advance();
        depth--;
        return arr;
      }
      if (input[pos] === ',') {
        advance();
        skipWhitespace();
        if (input[pos] === ']') {
          throw new JsonLimitAbort(err('JSON_TRAILING_COMMA', pointer, 'Trailing comma is forbidden in JSON arrays.'));
        }
        continue;
      }
      throw new JsonLimitAbort(err('JSON_EXPECTED_COMMA_OR_BRACKET', pointer, 'Expected "," or "]" in array.'));
    }
  };

  let value: unknown;
  try {
    value = parseValue('');
    skipWhitespace();
    if (pos < input.length) {
      diagnostics.push(
        err('JSON_TRAILING_DATA', '', `Unexpected trailing content after root value at "${input.slice(pos, pos + 16)}".`),
      );
    }
  } catch (e) {
    if (e instanceof JsonLimitAbort) {
      diagnostics.push(e.diagnostic);
    } else {
      throw e;
    }
  }

  const hasError = diagnostics.some((d) => d.severity === 'error');
  return {
    ok: !hasError,
    value,
    diagnostics,
    locations,
    bytes,
    maxDepthObserved,
    nodeCount,
  };
}
