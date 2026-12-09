const BINARY_PREC = {
  'or': 1,
  'and': 2,
  '<': 3, '>': 3, '<=': 3, '>=': 3, '~=': 3, '==': 3,
  '..': 4,
  '+': 5, '-': 5,
  '*': 6, '/': 6, '//': 6, '%': 6,
  '^': 8,
};

const RIGHT_ASSOC = new Set(['..', '^']);
const UNARY_PREC = 7;

function escapeLuauBytes(bytes) {
  let out = '"';
  for (let i = 0; i < bytes.length; i++) {
    const b = bytes[i];
    if (b === 92) out += '\\\\';
    else if (b === 34) out += '\\"';
    else if (b === 10) out += '\\n';
    else if (b === 13) out += '\\r';
    else if (b === 9) out += '\\t';
    else if (b >= 32 && b <= 126) out += String.fromCharCode(b);
    else out += `\\${String(b).padStart(3, '0')}`;
  }
  out += '"';
  return out;
}

function escapeAsciiString(str) {
  return `"${str.replace(/\\/g, '\\\\').replace(/"/g, '\\"')}"`;
}

function buildRuntimeHeader(runtime, nameGen, minify) {
  const nl = minify ? ';' : '\n';
  const lines = [];

  if (runtime.usedTostring) {
    lines.push(`local ${runtime.tostringVar}=tostring`);
  }
  if (runtime.usedBxor) {
    lines.push(`local ${runtime.bxorVar}=bit32.bxor`);
  }

  if (runtime.stringConfig) {
    const { alphabet, key, mult, salt, pool } = runtime.stringConfig;
    const vAlpha = nameGen.next();
    const vLookup = nameGen.next();
    const vKey = nameGen.next();
    const vPool = nameGen.next();
    const vCache = nameGen.next();
    const vByte = nameGen.next();
    const vChar = nameGen.next();
    const vConcat = nameGen.next();
    const vBxor = nameGen.next();
    const vBor = nameGen.next();
    const vBand = nameGen.next();
    const vLsh = nameGen.next();
    const vRsh = nameGen.next();

    const poolEntries = pool.map(escapeAsciiString).join(',');
    const keyEntries = key.join(',');

    // Isolated inside an IIFE so the entire decoder consumes only 1 local register in user scope
    const decoderBody = [
      `local ${vByte},${vChar},${vConcat}=string.byte,string.char,table.concat`,
      `local ${vBxor},${vBor},${vBand},${vLsh},${vRsh}=bit32.bxor,bit32.bor,bit32.band,bit32.lshift,bit32.rshift`,
      `local ${vAlpha}=${escapeAsciiString(alphabet)}`,
      `local ${vLookup}={}`,
      `for _i=1,64 do ${vLookup}[${vByte}(${vAlpha},_i)]=_i-1 end`,
      `local ${vKey}={${keyEntries}}`,
      `local ${vPool}={${poolEntries}}`,
      `local ${vCache}={}`,
      `return function(_idx)` +
        ` local _c=${vCache}[_idx];if _c~=nil then return _c end;` +
        ` local _s=${vPool}[_idx];local _n=#_s;if _n==0 then ${vCache}[_idx]="";return "" end;` +
        ` local _o={};local _p=0;local _i=1;` +
        ` while _i<=_n do` +
        ` local _a=${vLookup}[${vByte}(_s,_i)];local _b=${vLookup}[${vByte}(_s,_i+1)];` +
        ` _p+=1;_o[_p]=${vBor}(${vLsh}(_a,2),${vRsh}(_b,4));` +
        ` if _i+2<=_n then` +
        ` local _d=${vLookup}[${vByte}(_s,_i+2)];` +
        ` _p+=1;_o[_p]=${vBand}(${vBor}(${vLsh}(_b,4),${vRsh}(_d,2)),255);` +
        ` if _i+3<=_n then` +
        ` local _e=${vLookup}[${vByte}(_s,_i+3)];` +
        ` _p+=1;_o[_p]=${vBand}(${vBor}(${vLsh}(_d,6),_e),255)` +
        ` end` +
        ` end;` +
        ` _i+=4` +
        ` end;` +
        ` local _kl=#${vKey};` +
        ` for _j=1,_p do` +
        ` local _j0=_j-1;` +
        ` local _m=(${vKey}[(_j0%_kl)+1]+((_j0*${mult}+${salt})%256))%256;` +
        ` _o[_j]=${vChar}(${vBxor}(_o[_j],_m))` +
        ` end;` +
        ` local _r=${vConcat}(_o);${vCache}[_idx]=_r;return _r` +
        ` end`,
    ].join(';');

    lines.push(`local ${runtime.decoderFnName}=(function() ${decoderBody} end)()`);
  }

  return lines.length > 0 ? lines.join(nl) + nl : '';
}

export function generateLuau(ast, runtime, nameGen, options = {}) {
  const minify = Boolean(options.minify);
  const sep = minify ? '' : ' ';

  function emitExpr(node, parentPrec = 0, isRightChild = false) {
    switch (node.type) {
      case 'Identifier':
        return node.name;
      case 'NumberLiteral':
        return node.raw !== undefined ? String(node.raw) : String(node.value);
      case 'StringLiteral':
        return escapeLuauBytes(node.bytes);
      case 'NilLiteral':
        return 'nil';
      case 'BooleanLiteral':
        return node.value ? 'true' : 'false';
      case 'VarargLiteral':
        return '...';
      case 'ParenExpression':
        return `(${emitExpr(node.expression, 0)})`;
      case 'UnaryExpression': {
        const arg = emitExpr(node.argument, UNARY_PREC);
        let res;
        if (node.operator === 'not') {
          res = `not ${arg}`;
        } else if (node.operator === '-' && arg.startsWith('-')) {
          res = `- (${arg})`;
        } else {
          res = `${node.operator}${arg}`;
        }
        return parentPrec > UNARY_PREC ? `(${res})` : res;
      }
      case 'BinaryExpression': {
        const prec = BINARY_PREC[node.operator] || 0;
        const rightAssoc = RIGHT_ASSOC.has(node.operator);
        const leftStr = emitExpr(node.left, rightAssoc ? prec + 1 : prec, false);
        const rightStr = emitExpr(node.right, rightAssoc ? prec : prec + 1, true);
        const needsSpace =
          node.operator === 'and' ||
          node.operator === 'or' ||
          node.operator === '..';
        let opStr;
        if (needsSpace) {
          opStr = ` ${node.operator} `;
        } else if (node.operator === '-' && rightStr.startsWith('-')) {
          // Never emit `--` (which Luau parses as a comment)
          opStr = `${sep}- `;
        } else {
          opStr = `${sep}${node.operator}${sep}`;
        }
        const res = `${leftStr}${opStr}${rightStr}`;
        const needParens =
          prec < parentPrec ||
          (prec === parentPrec && isRightChild && !rightAssoc);
        return needParens ? `(${res})` : res;
      }
      case 'MemberExpression': {
        const baseNeedsParen =
          node.base.type !== 'Identifier' &&
          node.base.type !== 'MemberExpression' &&
          node.base.type !== 'IndexExpression' &&
          node.base.type !== 'CallExpression' &&
          node.base.type !== 'MethodCallExpression' &&
          node.base.type !== 'ParenExpression';
        const base = baseNeedsParen ? `(${emitExpr(node.base)})` : emitExpr(node.base);
        const joiner = node.isMethod ? ':' : '.';
        return `${base}${joiner}${node.property}`;
      }
      case 'IndexExpression': {
        const baseNeedsParen =
          node.base.type !== 'Identifier' &&
          node.base.type !== 'MemberExpression' &&
          node.base.type !== 'IndexExpression' &&
          node.base.type !== 'CallExpression' &&
          node.base.type !== 'MethodCallExpression' &&
          node.base.type !== 'ParenExpression';
        const base = baseNeedsParen ? `(${emitExpr(node.base)})` : emitExpr(node.base);
        return `${base}[${emitExpr(node.index)}]`;
      }
      case 'CallExpression': {
        const calleeNeedsParen =
          node.callee.type !== 'Identifier' &&
          node.callee.type !== 'MemberExpression' &&
          node.callee.type !== 'IndexExpression' &&
          node.callee.type !== 'CallExpression' &&
          node.callee.type !== 'MethodCallExpression' &&
          node.callee.type !== 'ParenExpression';
        const callee = calleeNeedsParen ? `(${emitExpr(node.callee)})` : emitExpr(node.callee);
        const args = node.args.map((a) => emitExpr(a)).join(`,${sep}`);
        return `${callee}(${args})`;
      }
      case 'MethodCallExpression': {
        const baseNeedsParen =
          node.base.type !== 'Identifier' &&
          node.base.type !== 'MemberExpression' &&
          node.base.type !== 'IndexExpression' &&
          node.base.type !== 'CallExpression' &&
          node.base.type !== 'MethodCallExpression' &&
          node.base.type !== 'ParenExpression';
        const base = baseNeedsParen ? `(${emitExpr(node.base)})` : emitExpr(node.base);
        const args = node.args.map((a) => emitExpr(a)).join(`,${sep}`);
        return `${base}:${node.method}(${args})`;
      }
      case 'TableConstructor': {
        const items = node.fields.map((f) => {
          if (f.type === 'TableComputedKey') {
            return `[${emitExpr(f.key)}]${sep}=${sep}${emitExpr(f.value)}`;
          }
          if (f.type === 'TableNamedKey') {
            return `${f.key}${sep}=${sep}${emitExpr(f.value)}`;
          }
          return emitExpr(f.value);
        });
        return `{${items.join(`,${sep}`)}}`;
      }
      case 'FunctionExpression': {
        const params = emitParams(node.params, node.isVararg);
        const body = emitBlock(node.body, 1);
        return minify
          ? `function(${params})${body ? ' ' + body + ' ' : ''}end`
          : `function(${params})\n${body}\nend`;
      }
      case 'IfExpression': {
        let out = `if ${emitExpr(node.branches[0].condition)} then ${emitExpr(node.branches[0].value)}`;
        for (let i = 1; i < node.branches.length; i++) {
          out += ` elseif ${emitExpr(node.branches[i].condition)} then ${emitExpr(node.branches[i].value)}`;
        }
        out += ` else ${emitExpr(node.alternate)}`;
        return `(${out})`;
      }
      default:
        throw new Error(`Unsupported AST expression node: ${node.type}`);
    }
  }

  function emitParams(params, isVararg) {
    const parts = params.map((p) => p.name);
    if (isVararg) parts.push('...');
    return parts.join(`,${sep}`);
  }

  function emitStatement(stmt, depth) {
    const indent = minify ? '' : '  '.repeat(depth);
    const nl = minify ? ' ' : '\n';

    switch (stmt.type) {
      case 'LocalStatement': {
        const names = stmt.names.map((n) => n.name).join(`,${sep}`);
        if (stmt.init.length === 0) return `${indent}local ${names}`;
        const vals = stmt.init.map((v) => emitExpr(v)).join(`,${sep}`);
        return `${indent}local ${names}${sep}=${sep}${vals}`;
      }
      case 'LocalFunctionStatement': {
        const params = emitParams(stmt.params, stmt.isVararg);
        const body = emitBlock(stmt.body, depth + 1);
        return `${indent}local function ${stmt.name.name}(${params})${nl}${body}${nl}${indent}end`;
      }
      case 'FunctionStatement': {
        const params = emitParams(stmt.params, stmt.isVararg);
        const body = emitBlock(stmt.body, depth + 1);
        return `${indent}function ${emitExpr(stmt.target)}(${params})${nl}${body}${nl}${indent}end`;
      }
      case 'AssignmentStatement': {
        const targets = stmt.targets.map((t) => emitExpr(t)).join(`,${sep}`);
        const values = stmt.values.map((v) => emitExpr(v)).join(`,${sep}`);
        return `${indent}${targets}${sep}=${sep}${values}`;
      }
      case 'CompoundAssignmentStatement':
        return `${indent}${emitExpr(stmt.target)}${sep}${stmt.operator}${sep}${emitExpr(stmt.value)}`;
      case 'CallStatement':
        return `${indent}${emitExpr(stmt.expression)}`;
      case 'IfStatement': {
        let out = `${indent}if ${emitExpr(stmt.branches[0].condition)} then${nl}${emitBlock(stmt.branches[0].body, depth + 1)}`;
        for (let i = 1; i < stmt.branches.length; i++) {
          out += `${nl}${indent}elseif ${emitExpr(stmt.branches[i].condition)} then${nl}${emitBlock(stmt.branches[i].body, depth + 1)}`;
        }
        if (stmt.alternate) {
          out += `${nl}${indent}else${nl}${emitBlock(stmt.alternate, depth + 1)}`;
        }
        out += `${nl}${indent}end`;
        return out;
      }
      case 'WhileStatement':
        return `${indent}while ${emitExpr(stmt.condition)} do${nl}${emitBlock(stmt.body, depth + 1)}${nl}${indent}end`;
      case 'RepeatStatement':
        return `${indent}repeat${nl}${emitBlock(stmt.body, depth + 1)}${nl}${indent}until ${emitExpr(stmt.condition)}`;
      case 'ForNumericStatement': {
        const stepPart = stmt.step ? `,${sep}${emitExpr(stmt.step)}` : '';
        return `${indent}for ${stmt.variable.name}${sep}=${sep}${emitExpr(stmt.init)},${sep}${emitExpr(stmt.limit)}${stepPart} do${nl}${emitBlock(stmt.body, depth + 1)}${nl}${indent}end`;
      }
      case 'ForGenericStatement': {
        const vars = stmt.variables.map((v) => v.name).join(`,${sep}`);
        const iters = stmt.iterators.map((e) => emitExpr(e)).join(`,${sep}`);
        return `${indent}for ${vars} in ${iters} do${nl}${emitBlock(stmt.body, depth + 1)}${nl}${indent}end`;
      }
      case 'DoStatement':
        return `${indent}do${nl}${emitBlock(stmt.body, depth + 1)}${nl}${indent}end`;
      case 'ReturnStatement': {
        if (stmt.values.length === 0) return `${indent}return`;
        return `${indent}return ${stmt.values.map((v) => emitExpr(v)).join(`,${sep}`)}`;
      }
      case 'BreakStatement':
        return `${indent}break`;
      case 'ContinueStatement':
        return `${indent}continue`;
      default:
        throw new Error(`Unsupported AST statement node: ${stmt.type}`);
    }
  }

  function emitBlock(stmts, depth) {
    if (stmts.length === 0) return '';
    const rendered = stmts.map((s) => emitStatement(s, depth));
    if (minify) {
      return rendered.join(';');
    }
    let out = rendered[0];
    for (let i = 1; i < rendered.length; i++) {
      const trimmed = rendered[i].trimStart();
      if (trimmed.startsWith('(')) {
        out += ';\n' + rendered[i];
      } else {
        out += '\n' + rendered[i];
      }
    }
    return out;
  }

  const runtimeCode = buildRuntimeHeader(runtime, nameGen, minify);
  const bodyCode = emitBlock(ast.body, 1);
  const banner = '--[[ Obfuscated with LuauShield ]]\n';

  if (minify) {
    return `${banner}return(function(...)${runtimeCode}${bodyCode} end)(...)`;
  }
  return `${banner}return (function(...)\n${runtimeCode}${bodyCode}\nend)(...)\n`;
}
