import { TokenType, LuauSyntaxError, tokenize } from './lexer.js';

const COMPOUND_OPS = new Set(['+=', '-=', '*=', '/=', '//=', '%=', '^=', '..=']);

const BINARY_PRECEDENCE = {
  'or': [1, 1],
  'and': [2, 2],
  '<': [3, 3], '>': [3, 3], '<=': [3, 3], '>=': [3, 3], '~=': [3, 3], '==': [3, 3],
  '..': [5, 4], // right-associative
  '+': [6, 6], '-': [6, 6],
  '*': [7, 7], '/': [7, 7], '//': [7, 7], '%': [7, 7],
  '^': [10, 9], // right-associative
};

const UNARY_PRECEDENCE = 8;

const BLOCK_TERMINATORS = new Set(['end', 'else', 'elseif', 'until']);

function isAssignable(node) {
  return (
    node.type === 'Identifier' ||
    node.type === 'MemberExpression' ||
    node.type === 'IndexExpression'
  );
}

export function parseLuau(source) {
  const tokens = tokenize(source);
  let pos = 0;

  function current() {
    return tokens[pos];
  }

  function peek(offset = 1) {
    return tokens[Math.min(pos + offset, tokens.length - 1)];
  }

  function advance() {
    const tok = tokens[pos];
    if (pos < tokens.length - 1) pos++;
    return tok;
  }

  function isKeyword(kw, tok = current()) {
    return tok.type === TokenType.KEYWORD && tok.value === kw;
  }

  function isPunct(p, tok = current()) {
    return tok.type === TokenType.PUNCT && tok.value === p;
  }

  function isIdent(name, tok = current()) {
    return tok.type === TokenType.IDENT && (name === undefined || tok.value === name);
  }

  function expectKeyword(kw) {
    const tok = current();
    if (!isKeyword(kw, tok)) {
      throw new LuauSyntaxError(`Expected keyword "${kw}", got "${tok.value || tok.type}"`, tok.line, tok.column);
    }
    return advance();
  }

  function expectPunct(p) {
    const tok = current();
    if (!isPunct(p, tok)) {
      throw new LuauSyntaxError(`Expected "${p}", got "${tok.value || tok.type}"`, tok.line, tok.column);
    }
    return advance();
  }

  function expectIdent() {
    const tok = current();
    if (tok.type !== TokenType.IDENT) {
      throw new LuauSyntaxError(`Expected identifier, got "${tok.value || tok.type}"`, tok.line, tok.column);
    }
    return advance();
  }

  function matchPunct(p) {
    if (isPunct(p)) {
      advance();
      return true;
    }
    return false;
  }

  function matchKeyword(kw) {
    if (isKeyword(kw)) {
      advance();
      return true;
    }
    return false;
  }

  // ---------- Luau Type Annotation Skipper ----------
  function skipGenericParamList() {
    if (!isPunct('<')) return;
    expectPunct('<');
    while (!isPunct('>') && current().type !== TokenType.EOF) {
      if (isIdent()) advance();
      if (matchPunct('...')) {
        // generic type pack T...
      }
      if (matchPunct('=')) {
        skipType();
      }
      if (!matchPunct(',')) break;
    }
    expectPunct('>');
  }

  function skipGenericArgList() {
    if (!isPunct('<')) return;
    expectPunct('<');
    while (!isPunct('>') && current().type !== TokenType.EOF) {
      if (isPunct('(')) {
        skipType();
      } else {
        skipType();
      }
      if (!matchPunct(',')) break;
    }
    expectPunct('>');
  }

  function skipType() {
    // Allow leading | or & in Luau multiline union/intersection types
    while (isPunct('|') || isPunct('&')) advance();
    skipSimpleType();
    while (isPunct('|') || isPunct('&')) {
      advance();
      skipSimpleType();
    }
  }

  function skipSimpleType() {
    const tok = current();

    // Generic function type: <T>(x: T) -> T
    if (isPunct('<')) {
      skipGenericParamList();
      skipParenOrFunctionType();
      if (matchPunct('?')) { /* optional */ }
      return;
    }

    // Parenthesized type or function type: (number) or (a: number) -> string
    if (isPunct('(')) {
      skipParenOrFunctionType();
      if (matchPunct('?')) { /* optional */ }
      return;
    }

    // Variadic type pack: ...string
    if (isPunct('...')) {
      advance();
      skipSimpleType();
      return;
    }

    // Table type: { [K]: V, prop: T, read x: number }
    if (isPunct('{')) {
      expectPunct('{');
      while (!isPunct('}') && current().type !== TokenType.EOF) {
        if ((isIdent('read') || isIdent('write')) && (isIdent(undefined, peek(1)) || isPunct('[', peek(1)))) {
          advance();
        }
        if (isPunct('[')) {
          expectPunct('[');
          skipType();
          expectPunct(']');
          expectPunct(':');
          skipType();
        } else if (isIdent() && isPunct(':', peek(1))) {
          advance();
          expectPunct(':');
          skipType();
        } else {
          skipType();
        }
        if (!matchPunct(',') && !matchPunct(';')) break;
      }
      expectPunct('}');
      if (matchPunct('?')) { /* optional */ }
      return;
    }

    // typeof(expr)
    if (isIdent('typeof') && isPunct('(', peek(1))) {
      advance();
      expectPunct('(');
      parseExpression();
      expectPunct(')');
      if (matchPunct('?')) { /* optional */ }
      return;
    }

    // Singleton literal types: nil, true, false, "literal"
    if (isKeyword('nil') || isKeyword('true') || isKeyword('false') || tok.type === TokenType.STRING) {
      advance();
      if (matchPunct('?')) { /* optional */ }
      return;
    }

    // Named / module-qualified type: Players, Module.MyType<number>
    if (tok.type === TokenType.IDENT) {
      advance();
      while (matchPunct('.')) {
        expectIdent();
      }
      if (isPunct('<')) {
        skipGenericArgList();
      }
      if (matchPunct('?')) { /* optional */ }
      return;
    }

    throw new LuauSyntaxError(
      `Unexpected token "${tok.value || tok.type}" in type annotation`,
      tok.line,
      tok.column
    );
  }

  function skipParenOrFunctionType() {
    expectPunct('(');
    while (!isPunct(')') && current().type !== TokenType.EOF) {
      if (isPunct('...')) {
        advance();
        skipType();
      } else if (isIdent() && isPunct(':', peek(1))) {
        advance();
        expectPunct(':');
        skipType();
      } else {
        skipType();
      }
      if (!matchPunct(',')) break;
    }
    expectPunct(')');
    if (matchPunct('->')) {
      skipReturnType();
    }
  }

  function skipReturnType() {
    if (isPunct('(')) {
      skipParenOrFunctionType();
      return;
    }
    if (isPunct('...')) {
      advance();
      skipType();
      return;
    }
    skipType();
  }

  // ---------- Statements ----------
  function parseBlock() {
    const body = [];
    while (
      current().type !== TokenType.EOF &&
      !(current().type === TokenType.KEYWORD && BLOCK_TERMINATORS.has(current().value))
    ) {
      if (matchPunct(';')) continue;
      const stmt = parseStatement();
      if (stmt) {
        body.push(stmt);
        if (stmt.type === 'ReturnStatement') {
          matchPunct(';');
          break;
        }
      }
    }
    return body;
  }

  function isTypeAliasStart() {
    if (isIdent('export') && isIdent('type', peek(1)) && isIdent(undefined, peek(2))) {
      return true;
    }
    if (isIdent('type') && isIdent(undefined, peek(1))) {
      const after = peek(2);
      return isPunct('=', after) || isPunct('<', after);
    }
    return false;
  }

  function isContinueStatementStart() {
    if (!isIdent('continue')) return false;
    const next = peek(1);
    if (next.type === TokenType.PUNCT) {
      if (
        next.value === '=' || next.value === ',' || next.value === '.' ||
        next.value === ':' || next.value === '[' || next.value === '(' ||
        next.value === '{' || COMPOUND_OPS.has(next.value)
      ) {
        return false;
      }
    }
    if (next.type === TokenType.STRING) return false;
    return true;
  }

  function parseStatement() {
    const tok = current();

    // Contextual Luau type alias: [export] type Foo<T> = ...
    if (isTypeAliasStart()) {
      if (isIdent('export')) advance();
      advance(); // 'type'
      expectIdent();
      if (isPunct('<')) skipGenericParamList();
      expectPunct('=');
      skipType();
      return null; // Strip type declarations from runtime AST
    }

    // Contextual Luau continue
    if (isContinueStatementStart()) {
      advance();
      return { type: 'ContinueStatement', line: tok.line };
    }

    if (tok.type === TokenType.KEYWORD) {
      switch (tok.value) {
        case 'local': return parseLocalStatement();
        case 'function': return parseFunctionStatement();
        case 'if': return parseIfStatement();
        case 'while': return parseWhileStatement();
        case 'repeat': return parseRepeatStatement();
        case 'for': return parseForStatement();
        case 'do': return parseDoStatement();
        case 'return': return parseReturnStatement();
        case 'break':
          advance();
          return { type: 'BreakStatement', line: tok.line };
      }
    }

    return parseExprOrAssignmentStatement();
  }

  function parseLocalStatement() {
    const start = expectKeyword('local');
    if (matchKeyword('function')) {
      const nameTok = expectIdent();
      const fn = parseFunctionBody(false);
      return {
        type: 'LocalFunctionStatement',
        name: { type: 'Identifier', name: nameTok.value },
        params: fn.params,
        isVararg: fn.isVararg,
        body: fn.body,
        line: start.line,
      };
    }

    const names = [];
    do {
      const id = expectIdent();
      if (matchPunct(':')) skipType();
      names.push({ type: 'Identifier', name: id.value });
    } while (matchPunct(','));

    let init = [];
    if (matchPunct('=')) {
      init = parseExpressionList();
    }

    return {
      type: 'LocalStatement',
      names,
      init,
      line: start.line,
    };
  }

  function parseFunctionStatement() {
    const start = expectKeyword('function');
    const baseTok = expectIdent();
    let target = { type: 'Identifier', name: baseTok.value };
    let isMethod = false;

    while (matchPunct('.')) {
      const prop = expectIdent();
      target = {
        type: 'MemberExpression',
        base: target,
        property: prop.value,
      };
    }

    if (matchPunct(':')) {
      const method = expectIdent();
      target = {
        type: 'MemberExpression',
        base: target,
        property: method.value,
        isMethod: true,
      };
      isMethod = true;
    }

    const fn = parseFunctionBody(isMethod);
    return {
      type: 'FunctionStatement',
      target,
      isMethod,
      params: fn.params,
      isVararg: fn.isVararg,
      body: fn.body,
      line: start.line,
    };
  }

  function parseFunctionBody(isMethod) {
    if (isPunct('<')) skipGenericParamList();
    expectPunct('(');
    const params = [];
    let isVararg = false;

    if (!isPunct(')')) {
      while (true) {
        if (matchPunct('...')) {
          isVararg = true;
          if (matchPunct(':')) skipType();
          break;
        }
        const p = expectIdent();
        if (matchPunct(':')) skipType();
        params.push({ type: 'Identifier', name: p.value });
        if (!matchPunct(',')) break;
      }
    }
    expectPunct(')');

    if (matchPunct(':')) {
      skipReturnType();
    }

    const body = parseBlock();
    expectKeyword('end');
    return { params, isVararg, isMethod, body };
  }

  function parseIfStatement() {
    const start = expectKeyword('if');
    const branches = [];
    const cond = parseExpression();
    expectKeyword('then');
    const consequent = parseBlock();
    branches.push({ condition: cond, body: consequent });

    while (matchKeyword('elseif')) {
      const eCond = parseExpression();
      expectKeyword('then');
      const eBody = parseBlock();
      branches.push({ condition: eCond, body: eBody });
    }

    let alternate = null;
    if (matchKeyword('else')) {
      alternate = parseBlock();
    }
    expectKeyword('end');

    return {
      type: 'IfStatement',
      branches,
      alternate,
      line: start.line,
    };
  }

  function parseWhileStatement() {
    const start = expectKeyword('while');
    const condition = parseExpression();
    expectKeyword('do');
    const body = parseBlock();
    expectKeyword('end');
    return { type: 'WhileStatement', condition, body, line: start.line };
  }

  function parseRepeatStatement() {
    const start = expectKeyword('repeat');
    const body = parseBlock();
    expectKeyword('until');
    const condition = parseExpression();
    return { type: 'RepeatStatement', body, condition, line: start.line };
  }

  function parseForStatement() {
    const start = expectKeyword('for');
    const first = expectIdent();
    if (matchPunct(':')) skipType();

    if (matchPunct('=')) {
      const init = parseExpression();
      expectPunct(',');
      const limit = parseExpression();
      let step = null;
      if (matchPunct(',')) {
        step = parseExpression();
      }
      expectKeyword('do');
      const body = parseBlock();
      expectKeyword('end');
      return {
        type: 'ForNumericStatement',
        variable: { type: 'Identifier', name: first.value },
        init,
        limit,
        step,
        body,
        line: start.line,
      };
    }

    const variables = [{ type: 'Identifier', name: first.value }];
    while (matchPunct(',')) {
      const v = expectIdent();
      if (matchPunct(':')) skipType();
      variables.push({ type: 'Identifier', name: v.value });
    }
    expectKeyword('in');
    const iterators = parseExpressionList();
    expectKeyword('do');
    const body = parseBlock();
    expectKeyword('end');
    return {
      type: 'ForGenericStatement',
      variables,
      iterators,
      body,
      line: start.line,
    };
  }

  function parseDoStatement() {
    const start = expectKeyword('do');
    const body = parseBlock();
    expectKeyword('end');
    return { type: 'DoStatement', body, line: start.line };
  }

  function parseReturnStatement() {
    const start = expectKeyword('return');
    const values = [];
    const tok = current();
    const endsReturn =
      tok.type === TokenType.EOF ||
      isPunct(';') ||
      (tok.type === TokenType.KEYWORD && BLOCK_TERMINATORS.has(tok.value));

    if (!endsReturn) {
      values.push(...parseExpressionList());
    }
    return { type: 'ReturnStatement', values, line: start.line };
  }

  function parseExprOrAssignmentStatement() {
    const startTok = current();
    const first = parseSuffixedExpression();

    // Compound assignment (+=, -=, ..=, etc.)
    if (current().type === TokenType.PUNCT && COMPOUND_OPS.has(current().value)) {
      if (!isAssignable(first)) {
        throw new LuauSyntaxError('Invalid left-hand side in compound assignment', startTok.line, startTok.column);
      }
      const operator = advance().value;
      const value = parseExpression();
      return {
        type: 'CompoundAssignmentStatement',
        target: first,
        operator,
        value,
        line: startTok.line,
      };
    }

    // Multiple / single assignment
    if (isPunct(',') || isPunct('=')) {
      if (!isAssignable(first)) {
        throw new LuauSyntaxError('Invalid assignment target', startTok.line, startTok.column);
      }
      const targets = [first];
      while (matchPunct(',')) {
        const t = parseSuffixedExpression();
        if (!isAssignable(t)) {
          throw new LuauSyntaxError('Invalid assignment target', startTok.line, startTok.column);
        }
        targets.push(t);
      }
      expectPunct('=');
      const values = parseExpressionList();
      return {
        type: 'AssignmentStatement',
        targets,
        values,
        line: startTok.line,
      };
    }

    // Standalone call statement
    if (first.type === 'CallExpression' || first.type === 'MethodCallExpression') {
      return {
        type: 'CallStatement',
        expression: first,
        line: startTok.line,
      };
    }

    throw new LuauSyntaxError(
      `Expected assignment or function call, got unexpected expression`,
      startTok.line,
      startTok.column
    );
  }

  // ---------- Expressions ----------
  function parseExpressionList() {
    const list = [parseExpression()];
    while (matchPunct(',')) {
      list.push(parseExpression());
    }
    return list;
  }

  function parseExpression(minPrec = 1) {
    let left;
    const tok = current();

    // Unary operators: not, #, -
    if (
      isKeyword('not', tok) ||
      isPunct('#', tok) ||
      isPunct('-', tok)
    ) {
      const op = advance().value;
      const argument = parseExpression(UNARY_PRECEDENCE);
      left = { type: 'UnaryExpression', operator: op, argument };
    } else {
      left = parseSimpleExpression();
    }

    // Luau type cast (expr :: Type) — strip type at AST level
    while (matchPunct('::')) {
      skipType();
    }

    while (true) {
      const opTok = current();
      const op = (opTok.type === TokenType.PUNCT || opTok.type === TokenType.KEYWORD)
        ? opTok.value
        : null;
      const prec = op ? BINARY_PRECEDENCE[op] : null;
      if (!prec || prec[0] < minPrec) break;

      advance();
      const right = parseExpression(prec[1] + 1);
      left = {
        type: 'BinaryExpression',
        operator: op,
        left,
        right,
      };

      while (matchPunct('::')) {
        skipType();
      }
    }

    return left;
  }

  function parseSimpleExpression() {
    const tok = current();

    if (tok.type === TokenType.NUMBER) {
      advance();
      return { type: 'NumberLiteral', value: tok.value, raw: tok.raw };
    }

    if (tok.type === TokenType.STRING) {
      advance();
      return { type: 'StringLiteral', bytes: tok.bytes };
    }

    if (tok.type === TokenType.INTERP_START) {
      return parseInterpolatedString();
    }

    if (isKeyword('nil')) {
      advance();
      return { type: 'NilLiteral' };
    }

    if (isKeyword('true')) {
      advance();
      return { type: 'BooleanLiteral', value: true };
    }

    if (isKeyword('false')) {
      advance();
      return { type: 'BooleanLiteral', value: false };
    }

    if (isPunct('...')) {
      advance();
      return { type: 'VarargLiteral' };
    }

    if (isPunct('{')) {
      return parseTableConstructor();
    }

    if (isKeyword('function')) {
      advance();
      const fn = parseFunctionBody(false);
      return {
        type: 'FunctionExpression',
        params: fn.params,
        isVararg: fn.isVararg,
        body: fn.body,
      };
    }

    // Luau if-then-else expression
    if (isKeyword('if')) {
      return parseIfExpression();
    }

    return parseSuffixedExpression();
  }

  function parseInterpolatedString() {
    const first = advance(); // INTERP_START
    const parts = [first.bytes];
    const expressions = [];

    while (true) {
      expressions.push(parseExpression());
      if (current().type === TokenType.INTERP_MID) {
        parts.push(advance().bytes);
      } else if (current().type === TokenType.INTERP_END) {
        parts.push(advance().bytes);
        break;
      } else {
        const tok = current();
        throw new LuauSyntaxError('Expected closing "}" or "`" in interpolated string', tok.line, tok.column);
      }
    }

    return { type: 'InterpolatedString', parts, expressions };
  }

  function parseIfExpression() {
    expectKeyword('if');
    const branches = [];
    const cond = parseExpression();
    expectKeyword('then');
    const cons = parseExpression();
    branches.push({ condition: cond, value: cons });

    while (matchKeyword('elseif')) {
      const eCond = parseExpression();
      expectKeyword('then');
      const eVal = parseExpression();
      branches.push({ condition: eCond, value: eVal });
    }

    expectKeyword('else');
    const alternate = parseExpression();

    return {
      type: 'IfExpression',
      branches,
      alternate,
    };
  }

  function parseTableConstructor() {
    expectPunct('{');
    const fields = [];

    while (!isPunct('}') && current().type !== TokenType.EOF) {
      if (isPunct('[')) {
        expectPunct('[');
        const key = parseExpression();
        expectPunct(']');
        expectPunct('=');
        const value = parseExpression();
        fields.push({ type: 'TableComputedKey', key, value });
      } else if (isIdent() && isPunct('=', peek(1))) {
        const keyTok = advance();
        expectPunct('=');
        const value = parseExpression();
        fields.push({ type: 'TableNamedKey', key: keyTok.value, value });
      } else {
        const value = parseExpression();
        fields.push({ type: 'TableValue', value });
      }

      if (!matchPunct(',') && !matchPunct(';')) break;
    }

    expectPunct('}');
    return { type: 'TableConstructor', fields };
  }

  function parsePrimaryExpression() {
    const tok = current();
    if (matchPunct('(')) {
      const expr = parseExpression();
      expectPunct(')');
      return { type: 'ParenExpression', expression: expr };
    }
    if (tok.type === TokenType.IDENT) {
      advance();
      return { type: 'Identifier', name: tok.value };
    }
    throw new LuauSyntaxError(
      `Unexpected token "${tok.value || tok.type}" in expression`,
      tok.line,
      tok.column
    );
  }

  function parseCallArgs() {
    if (matchPunct('(')) {
      const args = [];
      if (!isPunct(')')) {
        args.push(...parseExpressionList());
      }
      expectPunct(')');
      return args;
    }
    if (current().type === TokenType.STRING) {
      const strTok = advance();
      return [{ type: 'StringLiteral', bytes: strTok.bytes }];
    }
    if (isPunct('{')) {
      return [parseTableConstructor()];
    }
    const tok = current();
    throw new LuauSyntaxError(`Expected function arguments, got "${tok.value || tok.type}"`, tok.line, tok.column);
  }

  function parseSuffixedExpression() {
    let expr = parsePrimaryExpression();

    while (true) {
      if (matchPunct('.')) {
        const prop = expectIdent();
        expr = { type: 'MemberExpression', base: expr, property: prop.value };
      } else if (matchPunct('[')) {
        const index = parseExpression();
        expectPunct(']');
        expr = { type: 'IndexExpression', base: expr, index };
      } else if (matchPunct(':')) {
        const method = expectIdent();
        const args = parseCallArgs();
        expr = { type: 'MethodCallExpression', base: expr, method: method.value, args };
      } else if (isPunct('(') || isPunct('{') || current().type === TokenType.STRING) {
        const args = parseCallArgs();
        expr = { type: 'CallExpression', callee: expr, args };
      } else {
        break;
      }
    }

    return expr;
  }

  const body = parseBlock();
  if (current().type !== TokenType.EOF) {
    const tok = current();
    throw new LuauSyntaxError(`Unexpected token "${tok.value || tok.type}"`, tok.line, tok.column);
  }

  return { type: 'Chunk', body };
}
