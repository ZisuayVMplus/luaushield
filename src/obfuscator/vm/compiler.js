const COMPOUND_TO_BIN = {
  '+=': '+',
  '-=': '-',
  '*=': '*',
  '/=': '/',
  '//=': '//',
  '%=': '%',
  '^=': '^',
  '..=': '..',
};

const BIN_OP_MAP = {
  '+': 'ADD',
  '-': 'SUB',
  '*': 'MUL',
  '/': 'DIV',
  '//': 'IDIV',
  '%': 'MOD',
  '^': 'POW',
  '..': 'CONCAT',
  '==': 'EQ',
  '~=': 'NEQ',
  '<': 'LT',
  '<=': 'LE',
};

const SAFE_DIRECT_ASSIGN_TYPES = new Set([
  'NumberLiteral',
  'StringLiteral',
  'BooleanLiteral',
  'NilLiteral',
  'Identifier',
  'MemberExpression',
  'IndexExpression',
  'UnaryExpression',
  'CallExpression',
  'MethodCallExpression',
  'TableConstructor',
  'FunctionExpression',
]);

function isSafeDirectAssignExpr(expr) {
  if (!expr) return false;
  if (SAFE_DIRECT_ASSIGN_TYPES.has(expr.type)) return true;
  if (expr.type === 'BinaryExpression') {
    return expr.operator !== 'and' && expr.operator !== 'or';
  }
  return false;
}

/**
 * Pass 1: วิเคราะห์ Lexical Scope เพื่อหาว่าตัวแปร local ตัวไหนถูก closure ภายในจับไปใช้ (captured)
 */
function analyzeCaptures(chunk) {
  let nextSymId = 1;
  const capturedSymbols = new Set();
  const nodeSymbols = new WeakMap();

  function createScope(parent, fnDepth) {
    return { parent, fnDepth, locals: new Map() };
  }

  function declare(scope, name, tagNode = null) {
    const sym = { id: nextSymId++, name, fnDepth: scope.fnDepth };
    scope.locals.set(name, sym);
    if (tagNode) nodeSymbols.set(tagNode, sym);
    return sym;
  }

  function resolve(scope, name) {
    let cur = scope;
    while (cur) {
      if (cur.locals.has(name)) {
        const sym = cur.locals.get(name);
        if (sym.fnDepth < scope.fnDepth) {
          capturedSymbols.add(sym.id);
        }
        return sym;
      }
      cur = cur.parent;
    }
    return null;
  }

  function walkBlock(stmts, scope) {
    for (const stmt of stmts) walkStmt(stmt, scope);
  }

  function walkFunction(fnNode, outerScope, fnNameNode = null) {
    if (fnNameNode) {
      declare(outerScope, fnNameNode.name, fnNameNode);
    }
    const fnScope = createScope(outerScope, outerScope.fnDepth + 1);
    if (fnNode.isMethod) {
      declare(fnScope, 'self', fnNode);
    }
    for (const p of fnNode.params) {
      declare(fnScope, p.name, p);
    }
    walkBlock(fnNode.body, fnScope);
  }

  function walkStmt(stmt, scope) {
    if (!stmt) return;
    switch (stmt.type) {
      case 'LocalStatement':
        for (const expr of stmt.init) walkExpr(expr, scope);
        for (const id of stmt.names) declare(scope, id.name, id);
        break;
      case 'LocalFunctionStatement':
        walkFunction(stmt, scope, stmt.name);
        break;
      case 'FunctionStatement':
        walkExpr(stmt.target, scope);
        walkFunction(stmt, scope, null);
        break;
      case 'AssignmentStatement':
        for (const t of stmt.targets) walkExpr(t, scope);
        for (const v of stmt.values) walkExpr(v, scope);
        break;
      case 'CompoundAssignmentStatement':
        walkExpr(stmt.target, scope);
        walkExpr(stmt.value, scope);
        break;
      case 'CallStatement':
        walkExpr(stmt.expression, scope);
        break;
      case 'IfStatement':
        for (const b of stmt.branches) {
          walkExpr(b.condition, scope);
          walkBlock(b.body, createScope(scope, scope.fnDepth));
        }
        if (stmt.alternate) {
          walkBlock(stmt.alternate, createScope(scope, scope.fnDepth));
        }
        break;
      case 'WhileStatement':
        walkExpr(stmt.condition, scope);
        walkBlock(stmt.body, createScope(scope, scope.fnDepth));
        break;
      case 'RepeatStatement': {
        const repScope = createScope(scope, scope.fnDepth);
        walkBlock(stmt.body, repScope);
        walkExpr(stmt.condition, repScope);
        break;
      }
      case 'ForNumericStatement': {
        walkExpr(stmt.init, scope);
        walkExpr(stmt.limit, scope);
        if (stmt.step) walkExpr(stmt.step, scope);
        const forScope = createScope(scope, scope.fnDepth);
        declare(forScope, stmt.variable.name, stmt.variable);
        walkBlock(stmt.body, forScope);
        break;
      }
      case 'ForGenericStatement': {
        for (const it of stmt.iterators) walkExpr(it, scope);
        const forScope = createScope(scope, scope.fnDepth);
        for (const v of stmt.variables) declare(forScope, v.name, v);
        walkBlock(stmt.body, forScope);
        break;
      }
      case 'DoStatement':
        walkBlock(stmt.body, createScope(scope, scope.fnDepth));
        break;
      case 'ReturnStatement':
        for (const v of stmt.values) walkExpr(v, scope);
        break;
    }
  }

  function walkExpr(expr, scope) {
    if (!expr) return;
    switch (expr.type) {
      case 'Identifier':
        resolve(scope, expr.name);
        break;
      case 'MemberExpression':
        walkExpr(expr.base, scope);
        break;
      case 'IndexExpression':
        walkExpr(expr.base, scope);
        walkExpr(expr.index, scope);
        break;
      case 'CallExpression':
        walkExpr(expr.callee, scope);
        for (const a of expr.args) walkExpr(a, scope);
        break;
      case 'MethodCallExpression':
        walkExpr(expr.base, scope);
        for (const a of expr.args) walkExpr(a, scope);
        break;
      case 'BinaryExpression':
        walkExpr(expr.left, scope);
        walkExpr(expr.right, scope);
        break;
      case 'UnaryExpression':
        walkExpr(expr.argument, scope);
        break;
      case 'ParenExpression':
        walkExpr(expr.expression, scope);
        break;
      case 'FunctionExpression':
        walkFunction(expr, scope, null);
        break;
      case 'TableConstructor':
        for (const f of expr.fields) {
          if (f.type === 'TableComputedKey') {
            walkExpr(f.key, scope);
            walkExpr(f.value, scope);
          } else {
            walkExpr(f.value, scope);
          }
        }
        break;
      case 'IfExpression':
        for (const b of expr.branches) {
          walkExpr(b.condition, scope);
          walkExpr(b.value, scope);
        }
        walkExpr(expr.alternate, scope);
        break;
      case 'InterpolatedString':
        for (const e of expr.expressions) walkExpr(e, scope);
        break;
    }
  }

  const rootScope = createScope(null, 0);
  walkBlock(chunk.body, rootScope);
  return { capturedSymbols, nodeSymbols };
}

function isMultiResultExpr(expr) {
  return (
    expr &&
    (expr.type === 'CallExpression' ||
      expr.type === 'MethodCallExpression' ||
      expr.type === 'VarargLiteral')
  );
}

export function compileChunkToBytecode(chunk, buildLayout) {
  const { opMap } = buildLayout;
  const { capturedSymbols, nodeSymbols } = analyzeCaptures(chunk);
  const stats = { functions: 0, instructions: 0, constants: 0 };

  function compileProto(fnInfo, parentCtx) {
    stats.functions++;
    const code = [];
    const consts = [];
    const constCache = new Map();
    const protos = [];
    const upvalues = [];
    const upvalueMap = new Map();

    let regTop = 1;
    let maxReg = 1;
    let activeScope = null;
    const loopStack = [];

    function reserveMaxReg(r) {
      if (r > maxReg) maxReg = r;
    }

    function allocReg() {
      const r = regTop++;
      if (r > maxReg) maxReg = r;
      return r;
    }

    function freeTo(targetTop) {
      regTop = targetTop;
    }

    function emit(opName, a = 0, b = 0, c = 0) {
      stats.instructions++;
      code.push({ op: opMap[opName], opName, a, b, c });
      return code.length;
    }

    function currentPc() {
      return code.length + 1;
    }

    function patchJump(pc1Based, targetPc1Based) {
      code[pc1Based - 1].b = targetPc1Based;
    }

    function addNumConst(val) {
      const key = `num:${Object.is(val, -0) ? '-0' : val}`;
      if (constCache.has(key)) return constCache.get(key);
      consts.push({ type: 'num', value: Number(val) });
      const idx = consts.length;
      constCache.set(key, idx);
      stats.constants++;
      return idx;
    }

    function addBytesConst(bytes) {
      const arr = Array.from(bytes);
      const key = `str:${arr.join(',')}`;
      if (constCache.has(key)) return constCache.get(key);
      consts.push({ type: 'str', bytes: arr });
      const idx = consts.length;
      constCache.set(key, idx);
      stats.constants++;
      return idx;
    }

    function addAsciiConst(str) {
      return addBytesConst(Buffer.from(str, 'utf8'));
    }

    function pushScope() {
      activeScope = {
        parent: activeScope,
        vars: new Map(),
        savedRegTop: regTop,
      };
      return activeScope;
    }

    function popScope() {
      if (activeScope) {
        freeTo(activeScope.savedRegTop);
        activeScope = activeScope.parent;
      }
    }

    function bindLocal(name, tagNode, preAllocatedReg = null, forceBox = false) {
      const sym = tagNode ? nodeSymbols.get(tagNode) : null;
      const boxed = forceBox || (sym ? capturedSymbols.has(sym.id) : false);
      const reg = preAllocatedReg !== null ? preAllocatedReg : allocReg();
      const entry = { reg, boxed, symId: sym ? sym.id : null };
      activeScope.vars.set(name, entry);
      return entry;
    }

    function resolveUpvalue(symId) {
      if (upvalueMap.has(symId)) return upvalueMap.get(symId);
      if (!parentCtx) return null;

      const parentLocal = parentCtx.findLocalBySymId(symId);
      if (parentLocal) {
        upvalues.push({ inStack: true, index: parentLocal.reg });
        const idx = upvalues.length;
        upvalueMap.set(symId, idx);
        return idx;
      }

      const parentUpval = parentCtx.resolveUpvalue(symId);
      if (parentUpval !== null) {
        upvalues.push({ inStack: false, index: parentUpval });
        const idx = upvalues.length;
        upvalueMap.set(symId, idx);
        return idx;
      }

      return null;
    }

    function findLocalBySymId(symId) {
      let cur = activeScope;
      while (cur) {
        for (const entry of cur.vars.values()) {
          if (entry.symId === symId) return entry;
        }
        cur = cur.parent;
      }
      return null;
    }

    function findLocalByName(name) {
      let cur = activeScope;
      while (cur) {
        if (cur.vars.has(name)) return cur.vars.get(name);
        cur = cur.parent;
      }
      return null;
    }

    function lookupVar(name) {
      let cur = activeScope;
      while (cur) {
        if (cur.vars.has(name)) {
          return { kind: 'local', entry: cur.vars.get(name) };
        }
        cur = cur.parent;
      }
      let p = parentCtx;
      while (p) {
        const found = p.findLocalByName(name);
        if (found && found.symId !== null) {
          const upIdx = resolveUpvalue(found.symId);
          if (upIdx !== null) return { kind: 'upval', index: upIdx };
        }
        p = p.parentCtx;
      }
      return { kind: 'global', name };
    }

    function getDirectLocalReg(expr) {
      if (expr && expr.type === 'Identifier') {
        const resolved = lookupVar(expr.name);
        if (resolved.kind === 'local' && !resolved.entry.boxed) {
          return resolved.entry.reg;
        }
      }
      return null;
    }

    function compileExprToReg(expr) {
      const direct = getDirectLocalReg(expr);
      if (direct !== null) return direct;
      const reg = allocReg();
      compileExpr(expr, reg, 1);
      return reg;
    }

    const ctx = {
      parentCtx,
      findLocalBySymId,
      findLocalByName,
      resolveUpvalue,
    };

    pushScope();
    let paramIndex = 0;
    if (fnInfo.isMethod) {
      const r = allocReg();
      const entry = bindLocal('self', fnInfo, r);
      if (entry.boxed) emit('NEWBOX', r, r, 0);
      paramIndex++;
    }
    for (const p of fnInfo.params) {
      const r = allocReg();
      const entry = bindLocal(p.name, p, r);
      if (entry.boxed) emit('NEWBOX', r, r, 0);
      paramIndex++;
    }
    const numParams = paramIndex;

    function compileExpr(expr, destReg, retCount = 1) {
      const baseTemp = regTop;
      switch (expr.type) {
        case 'NilLiteral':
          emit('LOADNIL', destReg, 1, 0);
          break;

        case 'BooleanLiteral':
          emit('LOADBOOL', destReg, expr.value ? 1 : 0, 0);
          break;

        case 'NumberLiteral': {
          const k = addNumConst(expr.value);
          emit('LOADK', destReg, k, 0);
          break;
        }

        case 'StringLiteral': {
          const k = addBytesConst(expr.bytes);
          emit('LOADK', destReg, k, 0);
          break;
        }

        case 'VarargLiteral':
          emit('VARARG', destReg, retCount, 0);
          break;

        case 'ParenExpression':
          compileExpr(expr.expression, destReg, 1);
          break;

        case 'Identifier': {
          const resolved = lookupVar(expr.name);
          if (resolved.kind === 'local') {
            if (resolved.entry.boxed) {
              emit('GETBOX', destReg, resolved.entry.reg, 0);
            } else if (resolved.entry.reg !== destReg) {
              emit('MOVE', destReg, resolved.entry.reg, 0);
            }
          } else if (resolved.kind === 'upval') {
            emit('GETUPVAL', destReg, resolved.index, 0);
          } else {
            const k = addAsciiConst(resolved.name);
            emit('GETGLOBAL', destReg, k, 0);
          }
          break;
        }

        case 'MemberExpression': {
          const objReg = compileExprToReg(expr.base);
          const k = addAsciiConst(expr.property);
          emit('GETFIELD', destReg, objReg, k);
          freeTo(baseTemp);
          break;
        }

        case 'IndexExpression': {
          const objReg = compileExprToReg(expr.base);
          const idxReg = compileExprToReg(expr.index);
          emit('GETTABLE', destReg, objReg, idxReg);
          freeTo(baseTemp);
          break;
        }

        case 'UnaryExpression': {
          const argReg = compileExprToReg(expr.argument);
          const op = expr.operator === '-' ? 'UNM' : expr.operator === 'not' ? 'NOT' : 'LEN';
          emit(op, destReg, argReg, 0);
          freeTo(baseTemp);
          break;
        }

        case 'BinaryExpression': {
          if (expr.operator === 'and') {
            compileExpr(expr.left, destReg, 1);
            const jmp = emit('JMPF', destReg, 0, 0);
            compileExpr(expr.right, destReg, 1);
            patchJump(jmp, currentPc());
            break;
          }
          if (expr.operator === 'or') {
            compileExpr(expr.left, destReg, 1);
            const jmp = emit('JMPT', destReg, 0, 0);
            compileExpr(expr.right, destReg, 1);
            patchJump(jmp, currentPc());
            break;
          }

          let opName = BIN_OP_MAP[expr.operator];
          let leftExpr = expr.left;
          let rightExpr = expr.right;
          if (!opName) {
            opName = expr.operator === '>' ? 'LT' : 'LE';
            leftExpr = expr.right;
            rightExpr = expr.left;
          }

          const lReg = compileExprToReg(leftExpr);
          const rReg = compileExprToReg(rightExpr);
          emit(opName, destReg, lReg, rReg);
          freeTo(baseTemp);
          break;
        }

        case 'CallExpression': {
          const callBase = regTop;
          let funcReg;
          if (retCount === -1) {
            // Callers with retCount === -1 pre-allocate destReg at top of stack
            funcReg = destReg;
            freeTo(funcReg + 1);
          } else {
            funcReg = allocReg();
          }

          compileExpr(expr.callee, funcReg, 1);
          freeTo(funcReg + 1);

          let hasVarargTail = false;
          for (let i = 0; i < expr.args.length; i++) {
            const argReg = allocReg();
            const isLast = i === expr.args.length - 1;
            if (isLast && isMultiResultExpr(expr.args[i])) {
              compileExpr(expr.args[i], argReg, -1);
              hasVarargTail = true;
            } else {
              compileExpr(expr.args[i], argReg, 1);
              freeTo(argReg + 1);
            }
          }

          const argCount = hasVarargTail ? -1 : expr.args.length;
          if (retCount > 1) reserveMaxReg(funcReg + retCount - 1);
          emit('CALL', funcReg, argCount, retCount);

          if (retCount === 1) {
            if (destReg !== funcReg) emit('MOVE', destReg, funcReg, 0);
          } else if (retCount > 1) {
            for (let k = 0; k < retCount; k++) {
              if (destReg + k !== funcReg + k) {
                emit('MOVE', destReg + k, funcReg + k, 0);
              }
            }
          }
          freeTo(callBase);
          break;
        }

        case 'MethodCallExpression': {
          const callBase = regTop;
          let funcReg;
          if (retCount === -1) {
            funcReg = destReg;
            freeTo(funcReg + 1);
          } else {
            funcReg = allocReg();
          }

          const selfReg = allocReg();
          const objReg = compileExprToReg(expr.base);
          const k = addAsciiConst(expr.method);
          emit('SELF', funcReg, objReg, k);
          freeTo(selfReg + 1);

          let hasVarargTail = false;
          for (let i = 0; i < expr.args.length; i++) {
            const argReg = allocReg();
            const isLast = i === expr.args.length - 1;
            if (isLast && isMultiResultExpr(expr.args[i])) {
              compileExpr(expr.args[i], argReg, -1);
              hasVarargTail = true;
            } else {
              compileExpr(expr.args[i], argReg, 1);
              freeTo(argReg + 1);
            }
          }

          const argCount = hasVarargTail ? -1 : expr.args.length + 1;
          if (retCount > 1) reserveMaxReg(funcReg + retCount - 1);
          emit('CALL', funcReg, argCount, retCount);

          if (retCount === 1) {
            if (destReg !== funcReg) emit('MOVE', destReg, funcReg, 0);
          } else if (retCount > 1) {
            for (let k = 0; k < retCount; k++) {
              if (destReg + k !== funcReg + k) {
                emit('MOVE', destReg + k, funcReg + k, 0);
              }
            }
          }
          freeTo(callBase);
          break;
        }

        case 'FunctionExpression': {
          const childProto = compileProto(
            {
              params: expr.params,
              isVararg: expr.isVararg,
              isMethod: false,
              body: expr.body,
            },
            ctx
          );
          protos.push(childProto);
          emit('CLOSURE', destReg, protos.length, 0);
          break;
        }

        case 'TableConstructor': {
          const tblBase = regTop;
          const tblReg = allocReg();
          emit('NEWTABLE', tblReg, 0, 0);

          let arrayIdx = 1;
          let batchRegs = [];

          const flushArrayBatch = (isOpenEnd = false) => {
            if (batchRegs.length === 0) return;
            const count = isOpenEnd ? -1 : batchRegs.length;
            // B = count (or -1 for MULTIRES), C = starting array index
            emit('SETLIST', tblReg, count, arrayIdx);
            if (!isOpenEnd) arrayIdx += batchRegs.length;
            batchRegs = [];
            freeTo(tblReg + 1);
          };

          for (let i = 0; i < expr.fields.length; i++) {
            const f = expr.fields[i];
            if (f.type === 'TableValue') {
              const slotReg = allocReg();
              batchRegs.push(slotReg);
              const isLastField = i === expr.fields.length - 1;
              if (isLastField && isMultiResultExpr(f.value)) {
                compileExpr(f.value, slotReg, -1);
                flushArrayBatch(true);
              } else {
                compileExpr(f.value, slotReg, 1);
                freeTo(slotReg + 1);
                if (batchRegs.length >= 32) {
                  flushArrayBatch(false);
                }
              }
            } else {
              flushArrayBatch(false);
              if (f.type === 'TableNamedKey') {
                const valReg = compileExprToReg(f.value);
                const k = addAsciiConst(f.key);
                emit('SETFIELD', tblReg, k, valReg);
                freeTo(tblReg + 1);
              } else if (f.type === 'TableComputedKey') {
                const keyReg = compileExprToReg(f.key);
                const valReg = compileExprToReg(f.value);
                emit('SETTABLE', tblReg, keyReg, valReg);
                freeTo(tblReg + 1);
              }
            }
          }
          flushArrayBatch(false);

          if (destReg !== tblReg) {
            emit('MOVE', destReg, tblReg, 0);
          }
          freeTo(tblBase);
          break;
        }

        case 'IfExpression': {
          const endJumps = [];
          for (const branch of expr.branches) {
            const condReg = compileExprToReg(branch.condition);
            const falseJmp = emit('JMPF', condReg, 0, 0);
            freeTo(baseTemp);
            compileExpr(branch.value, destReg, 1);
            endJumps.push(emit('JMP', 0, 0, 0));
            patchJump(falseJmp, currentPc());
          }
          compileExpr(expr.alternate, destReg, 1);
          const endPc = currentPc();
          for (const j of endJumps) patchJump(j, endPc);
          break;
        }

        case 'InterpolatedString': {
          const accReg = allocReg();
          emit('LOADK', accReg, addBytesConst(expr.parts[0]), 0);
          for (let i = 0; i < expr.expressions.length; i++) {
            const valReg = allocReg();
            compileExpr(expr.expressions[i], valReg, 1);
            emit('TOSTR', valReg, valReg, 0);
            emit('CONCAT', accReg, accReg, valReg);
            freeTo(accReg + 1);

            if (expr.parts[i + 1].length > 0) {
              const partReg = allocReg();
              emit('LOADK', partReg, addBytesConst(expr.parts[i + 1]), 0);
              emit('CONCAT', accReg, accReg, partReg);
              freeTo(accReg + 1);
            }
          }
          if (destReg !== accReg) emit('MOVE', destReg, accReg, 0);
          freeTo(baseTemp);
          break;
        }

        default:
          throw new Error(`Unsupported AST expression type: ${expr.type}`);
      }
    }

    function compileExprListInto(exprs, startReg, expectedCount) {
      if (expectedCount === 0) return;
      if (exprs.length === 0) {
        emit('LOADNIL', startReg, expectedCount, 0);
        return;
      }

      const n = exprs.length;
      for (let i = 0; i < n; i++) {
        const targetReg = startReg + i;
        if (i === n - 1) {
          const needed = expectedCount - i;
          if (needed <= 0) {
            const tmp = allocReg();
            compileExpr(exprs[i], tmp, 0);
            freeTo(tmp);
          } else if (needed === 1) {
            compileExpr(exprs[i], targetReg, 1);
          } else if (isMultiResultExpr(exprs[i])) {
            compileExpr(exprs[i], targetReg, needed);
          } else {
            compileExpr(exprs[i], targetReg, 1);
            emit('LOADNIL', targetReg + 1, needed - 1, 0);
          }
        } else if (i < expectedCount) {
          compileExpr(exprs[i], targetReg, 1);
        } else {
          const tmp = allocReg();
          compileExpr(exprs[i], tmp, 0);
          freeTo(tmp);
        }
      }
    }

    function compileBlock(stmts) {
      for (const stmt of stmts) {
        compileStmt(stmt);
      }
    }

    function compileStmt(stmt) {
      if (!stmt) return;
      const stmtBase = regTop;

      switch (stmt.type) {
        case 'LocalStatement': {
          const count = stmt.names.length;
          const startReg = regTop;
          for (let i = 0; i < count; i++) allocReg();

          compileExprListInto(stmt.init, startReg, count);

          for (let i = 0; i < count; i++) {
            const r = startReg + i;
            const entry = bindLocal(stmt.names[i].name, stmt.names[i], r);
            if (entry.boxed) {
              emit('NEWBOX', r, r, 0);
            }
          }
          break;
        }

        case 'LocalFunctionStatement': {
          const r = allocReg();
          const entry = bindLocal(stmt.name.name, stmt.name, r);
          if (entry.boxed) {
            emit('NEWBOX', r, r, 0);
          }
          const childProto = compileProto(
            {
              params: stmt.params,
              isVararg: stmt.isVararg,
              isMethod: false,
              body: stmt.body,
            },
            ctx
          );
          protos.push(childProto);
          if (entry.boxed) {
            const fnReg = allocReg();
            emit('CLOSURE', fnReg, protos.length, 0);
            emit('SETBOX', fnReg, r, 0);
            freeTo(r + 1);
          } else {
            emit('CLOSURE', r, protos.length, 0);
          }
          break;
        }

        case 'FunctionStatement': {
          const childProto = compileProto(
            {
              params: stmt.params,
              isVararg: stmt.isVararg,
              isMethod: stmt.isMethod,
              body: stmt.body,
            },
            ctx
          );
          protos.push(childProto);
          const fnReg = allocReg();
          emit('CLOSURE', fnReg, protos.length, 0);

          if (stmt.target.type === 'Identifier') {
            const resolved = lookupVar(stmt.target.name);
            if (resolved.kind === 'local') {
              if (resolved.entry.boxed) emit('SETBOX', fnReg, resolved.entry.reg, 0);
              else emit('MOVE', resolved.entry.reg, fnReg, 0);
            } else if (resolved.kind === 'upval') {
              emit('SETUPVAL', fnReg, resolved.index, 0);
            } else {
              emit('SETGLOBAL', fnReg, addAsciiConst(resolved.name), 0);
            }
          } else if (stmt.target.type === 'MemberExpression') {
            const objReg = compileExprToReg(stmt.target.base);
            emit('SETFIELD', objReg, addAsciiConst(stmt.target.property), fnReg);
          }
          freeTo(stmtBase);
          break;
        }

        case 'AssignmentStatement': {
          // Fast-path for single assignment (eliminates redundant MOVE in hot loops)
          if (stmt.targets.length === 1 && stmt.values.length === 1) {
            const t = stmt.targets[0];
            const val = stmt.values[0];

            if (t.type === 'Identifier') {
              const r = lookupVar(t.name);
              if (r.kind === 'local' && !r.entry.boxed && isSafeDirectAssignExpr(val)) {
                compileExpr(val, r.entry.reg, 1);
                freeTo(stmtBase);
                break;
              }
              const valReg = compileExprToReg(val);
              if (r.kind === 'local') {
                if (r.entry.boxed) emit('SETBOX', valReg, r.entry.reg, 0);
                else if (r.entry.reg !== valReg) emit('MOVE', r.entry.reg, valReg, 0);
              } else if (r.kind === 'upval') {
                emit('SETUPVAL', valReg, r.index, 0);
              } else {
                emit('SETGLOBAL', valReg, addAsciiConst(r.name), 0);
              }
              freeTo(stmtBase);
              break;
            }

            if (t.type === 'MemberExpression') {
              const objReg = compileExprToReg(t.base);
              const valReg = compileExprToReg(val);
              emit('SETFIELD', objReg, addAsciiConst(t.property), valReg);
              freeTo(stmtBase);
              break;
            }

            if (t.type === 'IndexExpression') {
              const objReg = compileExprToReg(t.base);
              const idxReg = compileExprToReg(t.index);
              const valReg = compileExprToReg(val);
              emit('SETTABLE', objReg, idxReg, valReg);
              freeTo(stmtBase);
              break;
            }
          }

          // General multi-assignment
          const preparedTargets = stmt.targets.map((t) => {
            if (t.type === 'Identifier') {
              return { kind: 'var', resolved: lookupVar(t.name) };
            }
            if (t.type === 'MemberExpression') {
              const objReg = allocReg();
              compileExpr(t.base, objReg, 1);
              return { kind: 'field', objReg, keyConst: addAsciiConst(t.property) };
            }
            if (t.type === 'IndexExpression') {
              const objReg = allocReg();
              compileExpr(t.base, objReg, 1);
              const idxReg = allocReg();
              compileExpr(t.index, idxReg, 1);
              return { kind: 'index', objReg, idxReg };
            }
            throw new Error(`Invalid assignment target: ${t.type}`);
          });

          const count = preparedTargets.length;
          const rhsStart = regTop;
          for (let i = 0; i < count; i++) allocReg();
          compileExprListInto(stmt.values, rhsStart, count);

          for (let i = 0; i < count; i++) {
            const valReg = rhsStart + i;
            const pt = preparedTargets[i];
            if (pt.kind === 'var') {
              const r = pt.resolved;
              if (r.kind === 'local') {
                if (r.entry.boxed) emit('SETBOX', valReg, r.entry.reg, 0);
                else if (r.entry.reg !== valReg) emit('MOVE', r.entry.reg, valReg, 0);
              } else if (r.kind === 'upval') {
                emit('SETUPVAL', valReg, r.index, 0);
              } else {
                emit('SETGLOBAL', valReg, addAsciiConst(r.name), 0);
              }
            } else if (pt.kind === 'field') {
              emit('SETFIELD', pt.objReg, pt.keyConst, valReg);
            } else if (pt.kind === 'index') {
              emit('SETTABLE', pt.objReg, pt.idxReg, valReg);
            }
          }
          freeTo(stmtBase);
          break;
        }

        case 'CompoundAssignmentStatement': {
          const binOp = BIN_OP_MAP[COMPOUND_TO_BIN[stmt.operator]];
          const t = stmt.target;

          if (t.type === 'Identifier') {
            const r = lookupVar(t.name);
            if (r.kind === 'local' && !r.entry.boxed) {
              const rhsReg = compileExprToReg(stmt.value);
              emit(binOp, r.entry.reg, r.entry.reg, rhsReg);
              freeTo(stmtBase);
              break;
            }
            const curValReg = allocReg();
            if (r.kind === 'local') emit('GETBOX', curValReg, r.entry.reg, 0);
            else if (r.kind === 'upval') emit('GETUPVAL', curValReg, r.index, 0);
            else emit('GETGLOBAL', curValReg, addAsciiConst(r.name), 0);

            const rhsReg = compileExprToReg(stmt.value);
            emit(binOp, curValReg, curValReg, rhsReg);

            if (r.kind === 'local') emit('SETBOX', curValReg, r.entry.reg, 0);
            else if (r.kind === 'upval') emit('SETUPVAL', curValReg, r.index, 0);
            else emit('SETGLOBAL', curValReg, addAsciiConst(r.name), 0);
          } else if (t.type === 'MemberExpression') {
            const objReg = compileExprToReg(t.base);
            const curValReg = allocReg();
            const k = addAsciiConst(t.property);
            emit('GETFIELD', curValReg, objReg, k);
            const rhsReg = compileExprToReg(stmt.value);
            emit(binOp, curValReg, curValReg, rhsReg);
            emit('SETFIELD', objReg, k, curValReg);
          } else if (t.type === 'IndexExpression') {
            const objReg = compileExprToReg(t.base);
            const idxReg = compileExprToReg(t.index);
            const curValReg = allocReg();
            emit('GETTABLE', curValReg, objReg, idxReg);
            const rhsReg = compileExprToReg(stmt.value);
            emit(binOp, curValReg, curValReg, rhsReg);
            emit('SETTABLE', objReg, idxReg, curValReg);
          }
          freeTo(stmtBase);
          break;
        }

        case 'CallStatement':
          compileExpr(stmt.expression, stmtBase, 0);
          freeTo(stmtBase);
          break;

        case 'DoStatement':
          pushScope();
          compileBlock(stmt.body);
          popScope();
          break;

        case 'IfStatement': {
          const endJumps = [];
          for (const branch of stmt.branches) {
            const condReg = compileExprToReg(branch.condition);
            const falseJmp = emit('JMPF', condReg, 0, 0);
            freeTo(stmtBase);

            pushScope();
            compileBlock(branch.body);
            popScope();

            endJumps.push(emit('JMP', 0, 0, 0));
            patchJump(falseJmp, currentPc());
          }
          if (stmt.alternate) {
            pushScope();
            compileBlock(stmt.alternate);
            popScope();
          }
          const endPc = currentPc();
          for (const j of endJumps) patchJump(j, endPc);
          break;
        }

        case 'WhileStatement': {
          const loopCtx = { breakJumps: [], continueJumps: [] };
          loopStack.push(loopCtx);

          const condPc = currentPc();
          const condReg = compileExprToReg(stmt.condition);
          const exitJmp = emit('JMPF', condReg, 0, 0);
          freeTo(stmtBase);

          pushScope();
          compileBlock(stmt.body);
          popScope();

          emit('JMP', 0, condPc, 0);
          const endPc = currentPc();

          patchJump(exitJmp, endPc);
          for (const j of loopCtx.breakJumps) patchJump(j, endPc);
          for (const j of loopCtx.continueJumps) patchJump(j, condPc);
          loopStack.pop();
          break;
        }

        case 'RepeatStatement': {
          const loopCtx = { breakJumps: [], continueJumps: [] };
          loopStack.push(loopCtx);

          const startPc = currentPc();
          pushScope();
          compileBlock(stmt.body);

          const condPc = currentPc();
          const condReg = compileExprToReg(stmt.condition);
          emit('JMPF', condReg, startPc, 0);
          popScope();

          const endPc = currentPc();
          for (const j of loopCtx.breakJumps) patchJump(j, endPc);
          for (const j of loopCtx.continueJumps) patchJump(j, condPc);
          loopStack.pop();
          break;
        }

        case 'ForNumericStatement': {
          pushScope();
          const idxReg = allocReg();
          const limitReg = allocReg();
          const stepReg = allocReg();
          const userReg = allocReg();

          compileExpr(stmt.init, idxReg, 1);
          compileExpr(stmt.limit, limitReg, 1);
          if (stmt.step) {
            compileExpr(stmt.step, stepReg, 1);
          } else {
            emit('LOADK', stepReg, addNumConst(1), 0);
          }

          const prepPc = emit('FORPREP', idxReg, 0, 0);
          const bodyPc = currentPc();

          // FORLOOP already writes idx into R[userReg] (A + 3), so only box when captured
          const entry = bindLocal(stmt.variable.name, stmt.variable, userReg);
          if (entry.boxed) {
            emit('NEWBOX', userReg, idxReg, 0);
          }

          const loopCtx = { breakJumps: [], continueJumps: [] };
          loopStack.push(loopCtx);
          compileBlock(stmt.body);
          loopStack.pop();

          const stepPc = currentPc();
          patchJump(prepPc, stepPc);
          emit('FORLOOP', idxReg, bodyPc, 0);

          const endPc = currentPc();
          for (const j of loopCtx.breakJumps) patchJump(j, endPc);
          for (const j of loopCtx.continueJumps) patchJump(j, stepPc);
          popScope();
          break;
        }

        case 'ForGenericStatement': {
          pushScope();
          const iterReg = allocReg();
          const stateReg = allocReg();
          const ctrlReg = allocReg();

          compileExprListInto(stmt.iterators, iterReg, 3);
          freeTo(ctrlReg + 1);
          const prepPc = emit('FORGPREP', iterReg, 0, 0);
          const bodyPc = currentPc();

          const varCount = stmt.variables.length;
          for (let i = 0; i < varCount; i++) {
            const r = allocReg();
            const entry = bindLocal(stmt.variables[i].name, stmt.variables[i], r);
            if (entry.boxed) {
              emit('NEWBOX', r, r, 0);
            }
          }

          const loopCtx = { breakJumps: [], continueJumps: [] };
          loopStack.push(loopCtx);
          compileBlock(stmt.body);
          loopStack.pop();

          const loopPc = currentPc();
          patchJump(prepPc, loopPc);
          emit('FORGLOOP', iterReg, bodyPc, varCount);

          const endPc = currentPc();
          for (const j of loopCtx.breakJumps) patchJump(j, endPc);
          for (const j of loopCtx.continueJumps) patchJump(j, loopPc);
          popScope();
          break;
        }

        case 'BreakStatement': {
          const curLoop = loopStack[loopStack.length - 1];
          if (!curLoop) throw new Error('break statement outside loop');
          curLoop.breakJumps.push(emit('JMP', 0, 0, 0));
          break;
        }

        case 'ContinueStatement': {
          const curLoop = loopStack[loopStack.length - 1];
          if (!curLoop) throw new Error('continue statement outside loop');
          curLoop.continueJumps.push(emit('JMP', 0, 0, 0));
          break;
        }

        case 'ReturnStatement': {
          const n = stmt.values.length;
          if (n === 0) {
            emit('RETURN', 1, 0, 0);
          } else if (n === 1 && !isMultiResultExpr(stmt.values[0])) {
            const retReg = compileExprToReg(stmt.values[0]);
            emit('RETURN', retReg, 1, 0);
            freeTo(stmtBase);
          } else {
            const retStart = regTop;
            for (let i = 0; i < n; i++) allocReg();
            let hasOpenTail = false;
            for (let i = 0; i < n; i++) {
              if (i === n - 1 && isMultiResultExpr(stmt.values[i])) {
                compileExpr(stmt.values[i], retStart + i, -1);
                hasOpenTail = true;
              } else {
                compileExpr(stmt.values[i], retStart + i, 1);
              }
            }
            emit('RETURN', retStart, hasOpenTail ? -1 : n, 0);
            freeTo(stmtBase);
          }
          break;
        }

        default:
          throw new Error(`Unsupported AST statement type: ${stmt.type}`);
      }
    }

    compileBlock(fnInfo.body);
    emit('RETURN', 1, 0, 0);
    popScope();

    return {
      numParams,
      isVararg: Boolean(fnInfo.isVararg),
      maxReg,
      consts,
      code,
      upvalues,
      protos,
    };
  }

  const mainProto = compileProto(
    {
      params: [],
      isVararg: true,
      isMethod: false,
      body: chunk.body,
    },
    null
  );

  return { mainProto, stats };
}
