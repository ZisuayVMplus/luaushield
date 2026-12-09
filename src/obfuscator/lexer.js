export class LuauSyntaxError extends Error {
  constructor(message, line, column) {
    super(`${message} (line ${line}, column ${column})`);
    this.name = 'LuauSyntaxError';
    this.line = line;
    this.column = column;
  }
}

export const TokenType = Object.freeze({
  EOF: 'EOF',
  IDENT: 'IDENT',
  KEYWORD: 'KEYWORD',
  NUMBER: 'NUMBER',
  STRING: 'STRING',
  INTERP_START: 'INTERP_START',
  INTERP_MID: 'INTERP_MID',
  INTERP_END: 'INTERP_END',
  PUNCT: 'PUNCT',
});

export const LUAU_KEYWORDS = new Set([
  'and', 'break', 'do', 'else', 'elseif', 'end', 'false', 'for',
  'function', 'if', 'in', 'local', 'nil', 'not', 'or', 'repeat',
  'return', 'then', 'true', 'until', 'while',
]);

const THREE_CHAR_PUNCTS = new Set(['...', '..=', '//=']);
const TWO_CHAR_PUNCTS = new Set([
  '..', '==', '~=', '<=', '>=', '::', '->',
  '+=', '-=', '*=', '/=', '%=', '^=', '//',
]);
const ONE_CHAR_PUNCTS = new Set([
  '+', '-', '*', '/', '%', '^', '#', '<', '>', '=',
  '(', ')', '{', '}', '[', ']', ';', ':', ',', '.', '?', '|', '&',
]);

const utf8Encoder = new TextEncoder();

function pushUtf8(bytes, str) {
  const encoded = utf8Encoder.encode(str);
  for (let i = 0; i < encoded.length; i++) {
    bytes.push(encoded[i]);
  }
}

function isIdentStart(ch) {
  const c = ch.charCodeAt(0);
  return (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || c === 95;
}

function isIdentPart(ch) {
  const c = ch.charCodeAt(0);
  return (
    (c >= 65 && c <= 90) ||
    (c >= 97 && c <= 122) ||
    (c >= 48 && c <= 57) ||
    c === 95
  );
}

function isDigit(ch) {
  if (!ch) return false;
  const c = ch.charCodeAt(0);
  return c >= 48 && c <= 57;
}

function isHexDigit(ch) {
  if (!ch) return false;
  const c = ch.charCodeAt(0);
  return (
    (c >= 48 && c <= 57) ||
    (c >= 65 && c <= 70) ||
    (c >= 97 && c <= 102)
  );
}

export function tokenize(source) {
  const tokens = [];
  const len = source.length;
  let pos = 0;
  let line = 1;
  let col = 1;
  const interpStack = [];

  function peek(offset = 0) {
    return source[pos + offset] || '';
  }

  function advance() {
    const ch = source[pos++];
    if (ch === '\n') {
      line++;
      col = 1;
    } else {
      col++;
    }
    return ch;
  }

  function checkLongBracketLevel() {
    if (peek(0) !== '[') return -1;
    let level = 0;
    while (peek(1 + level) === '=') {
      level++;
    }
    if (peek(1 + level) === '[') {
      return level;
    }
    return -1;
  }

  function readLongString(level, startLine, startCol) {
    // Consume opening [=*[
    advance();
    for (let i = 0; i < level; i++) advance();
    advance();

    // Lua ignores an immediate first newline inside long brackets
    if (peek() === '\r' && peek(1) === '\n') {
      advance();
      advance();
    } else if (peek() === '\n') {
      advance();
    }

    const chars = [];
    while (pos < len) {
      if (peek() === ']') {
        let eqCount = 0;
        while (peek(1 + eqCount) === '=') eqCount++;
        if (eqCount === level && peek(1 + eqCount) === ']') {
          advance();
          for (let i = 0; i < level; i++) advance();
          advance();
          const str = chars.join('');
          const bytes = [];
          pushUtf8(bytes, str);
          return { text: str, bytes };
        }
      }
      if (peek() === '\r' && peek(1) === '\n') {
        advance();
        advance();
        chars.push('\n');
      } else {
        chars.push(advance());
      }
    }
    throw new LuauSyntaxError('Unterminated long string or comment', startLine, startCol);
  }

  function readEscape(bytes, startLine, startCol) {
    if (pos >= len) {
      throw new LuauSyntaxError('Unterminated escape sequence', startLine, startCol);
    }
    const esc = advance();
    switch (esc) {
      case 'a': bytes.push(7); return;
      case 'b': bytes.push(8); return;
      case 'f': bytes.push(12); return;
      case 'n': bytes.push(10); return;
      case 'r': bytes.push(13); return;
      case 't': bytes.push(9); return;
      case 'v': bytes.push(11); return;
      case '\\': bytes.push(92); return;
      case '"': bytes.push(34); return;
      case "'": bytes.push(39); return;
      case '`': bytes.push(96); return;
      case '{': bytes.push(123); return;
      case '\n': bytes.push(10); return;
      case '\r':
        if (peek() === '\n') advance();
        bytes.push(10);
        return;
      case 'z':
        while (pos < len && /\s/.test(peek())) advance();
        return;
      case 'x': {
        const h1 = advance();
        const h2 = advance();
        if (!isHexDigit(h1) || !isHexDigit(h2)) {
          throw new LuauSyntaxError('Invalid hexadecimal escape sequence', line, col);
        }
        bytes.push(parseInt(h1 + h2, 16));
        return;
      }
      case 'u': {
        if (advance() !== '{') {
          throw new LuauSyntaxError('Expected "{" after \\u', line, col);
        }
        let hex = '';
        while (pos < len && peek() !== '}') {
          const ch = advance();
          if (!isHexDigit(ch)) {
            throw new LuauSyntaxError('Invalid unicode escape digit', line, col);
          }
          hex += ch;
        }
        if (advance() !== '}' || hex.length === 0) {
          throw new LuauSyntaxError('Unterminated unicode escape', line, col);
        }
        const cp = parseInt(hex, 16);
        if (cp > 0x10ffff) {
          throw new LuauSyntaxError('Unicode code point out of range', line, col);
        }
        pushUtf8(bytes, String.fromCodePoint(cp));
        return;
      }
      default: {
        if (isDigit(esc)) {
          let digits = esc;
          if (isDigit(peek())) digits += advance();
          if (isDigit(peek())) digits += advance();
          const code = parseInt(digits, 10);
          if (code > 255) {
            throw new LuauSyntaxError('Decimal escape too large (> 255)', line, col);
          }
          bytes.push(code);
          return;
        }
        pushUtf8(bytes, esc);
      }
    }
  }

  function readQuotedString(quote, startLine, startCol) {
    advance(); // consume opening quote
    const bytes = [];
    while (pos < len) {
      const ch = peek();
      if (ch === quote) {
        advance();
        return { bytes };
      }
      if (ch === '\n' || ch === '\r') {
        throw new LuauSyntaxError('Unterminated string literal', startLine, startCol);
      }
      if (ch === '\\') {
        advance();
        readEscape(bytes, startLine, startCol);
      } else {
        pushUtf8(bytes, advance());
      }
    }
    throw new LuauSyntaxError('Unterminated string literal', startLine, startCol);
  }

  function readInterpolatedSegment(isStart, startLine, startCol) {
    const bytes = [];
    while (pos < len) {
      const ch = peek();
      if (ch === '`') {
        advance();
        if (isStart) {
          tokens.push({
            type: TokenType.STRING,
            bytes,
            line: startLine,
            column: startCol,
          });
        } else {
          interpStack.pop();
          tokens.push({
            type: TokenType.INTERP_END,
            bytes,
            line: startLine,
            column: startCol,
          });
        }
        return;
      }
      if (ch === '{') {
        advance();
        if (isStart) {
          interpStack.push({ braceDepth: 0 });
          tokens.push({
            type: TokenType.INTERP_START,
            bytes,
            line: startLine,
            column: startCol,
          });
        } else {
          tokens.push({
            type: TokenType.INTERP_MID,
            bytes,
            line: startLine,
            column: startCol,
          });
        }
        return;
      }
      if (ch === '\n' || ch === '\r') {
        throw new LuauSyntaxError('Unterminated interpolated string', startLine, startCol);
      }
      if (ch === '\\') {
        advance();
        readEscape(bytes, startLine, startCol);
      } else {
        pushUtf8(bytes, advance());
      }
    }
    throw new LuauSyntaxError('Unterminated interpolated string', startLine, startCol);
  }

  function readNumber(startLine, startCol) {
    let raw = '';
    if (peek() === '0' && (peek(1) === 'x' || peek(1) === 'X')) {
      raw += advance() + advance();
      let digits = '';
      while (pos < len && (isHexDigit(peek()) || peek() === '_')) {
        const ch = advance();
        raw += ch;
        if (ch !== '_') digits += ch;
      }
      if (!digits) {
        throw new LuauSyntaxError('Malformed hexadecimal number', startLine, startCol);
      }
      const value = parseInt(digits, 16);
      return { type: TokenType.NUMBER, raw, value, line: startLine, column: startCol };
    }

    if (peek() === '0' && (peek(1) === 'b' || peek(1) === 'B')) {
      raw += advance() + advance();
      let digits = '';
      while (pos < len && (peek() === '0' || peek() === '1' || peek() === '_')) {
        const ch = advance();
        raw += ch;
        if (ch !== '_') digits += ch;
      }
      if (!digits) {
        throw new LuauSyntaxError('Malformed binary number', startLine, startCol);
      }
      const value = parseInt(digits, 2);
      return { type: TokenType.NUMBER, raw, value, line: startLine, column: startCol };
    }

    while (pos < len && (isDigit(peek()) || peek() === '_')) {
      raw += advance();
    }
    if (peek() === '.' && peek(1) !== '.') {
      raw += advance();
      while (pos < len && (isDigit(peek()) || peek() === '_')) {
        raw += advance();
      }
    }
    if (peek() === 'e' || peek() === 'E') {
      raw += advance();
      if (peek() === '+' || peek() === '-') raw += advance();
      let hasExpDigit = false;
      while (pos < len && (isDigit(peek()) || peek() === '_')) {
        const ch = advance();
        raw += ch;
        if (ch !== '_') hasExpDigit = true;
      }
      if (!hasExpDigit) {
        throw new LuauSyntaxError('Malformed scientific notation number', startLine, startCol);
      }
    }

    const clean = raw.replace(/_/g, '');
    const value = Number(clean);
    if (Number.isNaN(value)) {
      throw new LuauSyntaxError(`Invalid number literal "${raw}"`, startLine, startCol);
    }
    return { type: TokenType.NUMBER, raw: clean, value, line: startLine, column: startCol };
  }

  // Skip UTF-8 BOM or Unix shebang if present
  if (source.startsWith('\uFEFF')) pos++;
  if (source.startsWith('#!', pos)) {
    while (pos < len && peek() !== '\n') advance();
  }

  while (pos < len) {
    const ch = peek();

    // Whitespace
    if (ch === ' ' || ch === '\t' || ch === '\n' || ch === '\r' || ch === '\f' || ch === '\v') {
      advance();
      continue;
    }

    // Comments
    if (ch === '-' && peek(1) === '-') {
      const startLine = line;
      const startCol = col;
      advance();
      advance();
      const level = checkLongBracketLevel();
      if (level >= 0) {
        readLongString(level, startLine, startCol);
      } else {
        while (pos < len && peek() !== '\n') advance();
      }
      continue;
    }

    const startLine = line;
    const startCol = col;

    // Brace tracking inside interpolated string expressions
    if (interpStack.length > 0) {
      if (ch === '{') {
        interpStack[interpStack.length - 1].braceDepth++;
        advance();
        tokens.push({ type: TokenType.PUNCT, value: '{', line: startLine, column: startCol });
        continue;
      }
      if (ch === '}') {
        const top = interpStack[interpStack.length - 1];
        if (top.braceDepth === 0) {
          advance(); // consume closing '}' of interpolation expression
          readInterpolatedSegment(false, startLine, startCol);
          continue;
        }
        top.braceDepth--;
        advance();
        tokens.push({ type: TokenType.PUNCT, value: '}', line: startLine, column: startCol });
        continue;
      }
    }

    // Interpolated string start
    if (ch === '`') {
      advance();
      readInterpolatedSegment(true, startLine, startCol);
      continue;
    }

    // Quoted strings
    if (ch === '"' || ch === "'") {
      const { bytes } = readQuotedString(ch, startLine, startCol);
      tokens.push({ type: TokenType.STRING, bytes, line: startLine, column: startCol });
      continue;
    }

    // Long strings
    if (ch === '[') {
      const level = checkLongBracketLevel();
      if (level >= 0) {
        const { bytes } = readLongString(level, startLine, startCol);
        tokens.push({ type: TokenType.STRING, bytes, line: startLine, column: startCol });
        continue;
      }
    }

    // Numbers
    if (isDigit(ch) || (ch === '.' && isDigit(peek(1)))) {
      tokens.push(readNumber(startLine, startCol));
      continue;
    }

    // Identifiers and keywords
    if (isIdentStart(ch)) {
      let ident = '';
      while (pos < len && isIdentPart(peek())) {
        ident += advance();
      }
      if (LUAU_KEYWORDS.has(ident)) {
        tokens.push({ type: TokenType.KEYWORD, value: ident, line: startLine, column: startCol });
      } else {
        tokens.push({ type: TokenType.IDENT, value: ident, line: startLine, column: startCol });
      }
      continue;
    }

    // Multi-char punctuators
    const three = source.slice(pos, pos + 3);
    if (THREE_CHAR_PUNCTS.has(three)) {
      advance(); advance(); advance();
      tokens.push({ type: TokenType.PUNCT, value: three, line: startLine, column: startCol });
      continue;
    }

    const two = source.slice(pos, pos + 2);
    if (TWO_CHAR_PUNCTS.has(two)) {
      advance(); advance();
      tokens.push({ type: TokenType.PUNCT, value: two, line: startLine, column: startCol });
      continue;
    }

    if (ONE_CHAR_PUNCTS.has(ch)) {
      advance();
      tokens.push({ type: TokenType.PUNCT, value: ch, line: startLine, column: startCol });
      continue;
    }

    throw new LuauSyntaxError(`Unexpected character "${ch}"`, startLine, startCol);
  }

  if (interpStack.length > 0) {
    throw new LuauSyntaxError('Unterminated interpolated string expression', line, col);
  }

  tokens.push({ type: TokenType.EOF, value: '', line, column: col });
  return tokens;
}
