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
  if (runtime.usedMethodHelper) {
    lines.push(`local function ${runtime.methodHelperVar}(_o,_k,...)return _o[_k](_o,...)end`);
  }

  if (runtime.constantConfig) {
    const {
      alphabet,
      key,
      mult,
      salt,
      blob,
      idxKey,
      integrityHash,
      hashMask,
    } = runtime.constantConfig;

    const vByte = nameGen.next();
    const vChar = nameGen.next();
    const vConcat = nameGen.next();
    const vTonum = nameGen.next();
    const vBxor = nameGen.next();
    const vBor = nameGen.next();
    const vBand = nameGen.next();
    const vLsh = nameGen.next();
    const vRsh = nameGen.next();
    const vAlpha = nameGen.next();
    const vKey = nameGen.next();
    const vBlob = nameGen.next();
    const vLut = nameGen.next();
    const vConsts = nameGen.next();
    const vTm = nameGen.next();

    const keyEntries = key.join(',');
    const maskedHash = (integrityHash ^ hashMask) >>> 0;
    const bodyParts = [];

    if (runtime.antiTamper) {
      bodyParts.push('local _t1=function()end');
    }

    bodyParts.push(
      `local ${vByte},${vChar},${vConcat},${vTonum}=string.byte,string.char,table.concat,tonumber`,
      `local ${vBxor},${vBor},${vBand},${vLsh},${vRsh}=bit32.bxor,bit32.bor,bit32.band,bit32.lshift,bit32.rshift`,
      `local ${vAlpha}=${escapeAsciiString(alphabet)}`,
      `local ${vKey}={${keyEntries}}`,
      `local ${vBlob}=${escapeAsciiString(blob)}`,
      `local ${vTm}=0`
    );

    // 3-layer Anti-Tamper coupled directly into the keystream:
    // (1) 32-bit rolling payload integrity checksum over alphabet + key + blob
    // (2) Anti-beautify line anchor check via debug.info
    // (3) Anti-Lua-hook check on core crypto primitives (never touches print/warn/game)
    if (runtime.antiTamper) {
      bodyParts.push(
        `local _h=2166136261`,
        `for _i=1,#${vAlpha} do _h=(${vBxor}(_h,${vByte}(${vAlpha},_i))*33+17)%4294967296 end`,
        `for _i=1,#${vKey} do _h=(${vBxor}(_h,${vKey}[_i])*33+17)%4294967296 end`,
        `for _i=1,#${vBlob} do _h=(${vBxor}(_h,${vByte}(${vBlob},_i))*33+17)%4294967296 end`,
        `${vTm}=${vBor}(${vTm},${vBxor}(_h,${vBxor}(${maskedHash},${hashMask})))`,
        `local _t2=function()end`,
        `if type(debug)=="table" and type(debug.info)=="function" then` +
          ` local _l1=debug.info(_t1,"l");local _l2=debug.info(_t2,"l");` +
          ` if type(_l1)=="number" and type(_l2)=="number" and _l1~=_l2 then ${vTm}=${vBor}(${vTm},(_l1>_l2 and (_l1-_l2) or (_l2-_l1))) end;` +
          ` local _fs={${vBxor},${vBor},${vBand},${vLsh},${vRsh},${vByte},${vChar},${vConcat},${vTonum}};` +
          ` for _i=1,#_fs do local _s,_l=debug.info(_fs[_i],"sl");if (_s~="[C]" and _s~="=[C]") or _l~=-1 then ${vTm}=${vBor}(${vTm},1337) end end` +
          ` end`,
        `if ${vTm}~=0 then local _q=0;while _q<5 do _q+=1 end;error("",0) end`
      );
    }

    // Shuffled Base64 decode -> Ciphertext-Autokey Rolling XOR (poisoned by vTm) -> Varint Constant Unpacker
    bodyParts.push(
      `local ${vLut}={}`,
      `for _i=1,64 do ${vLut}[${vByte}(${vAlpha},_i)]=_i-1 end`,
      `local _n=#${vBlob};local _o={};local _p=0;local _i=1`,
      `while _i<=_n do` +
        ` local _a=${vLut}[${vByte}(${vBlob},_i)];local _b=${vLut}[${vByte}(${vBlob},_i+1)];` +
        ` _p+=1;_o[_p]=${vBor}(${vLsh}(_a,2),${vRsh}(_b,4));` +
        ` if _i+2<=_n then` +
        ` local _d=${vLut}[${vByte}(${vBlob},_i+2)];` +
        ` _p+=1;_o[_p]=${vBand}(${vBor}(${vLsh}(_b,4),${vRsh}(_d,2)),255);` +
        ` if _i+3<=_n then` +
        ` local _e=${vLut}[${vByte}(${vBlob},_i+3)];` +
        ` _p+=1;_o[_p]=${vBand}(${vBor}(${vLsh}(_d,6),_e),255)` +
        ` end` +
        ` end;` +
        ` _i+=4` +
        ` end`,
      `local _kl=#${vKey};local _st=${salt};local _t8=${vTm}%256`,
      `for _j=1,_p do` +
        ` local _j0=_j-1;local _c=_o[_j];` +
        ` local _m=(${vKey}[(_j0%_kl)+1]+_st+((_j0*${mult})%256)+_t8)%256;` +
        ` _o[_j]=${vBxor}(_c,_m);_st=(_st*13+_c+7)%256` +
        ` end`,
      `local _pos=1`,
      `local function _rv() local _v,_sh=0,0;while true do local _b=_o[_pos];_pos+=1;_v=${vBor}(_v,${vLsh}(${vBand}(_b,127),_sh));if _b<128 then return _v end;_sh+=7 end end`,
      `local _cnt=_rv();local ${vConsts}={}`,
      `for _ci=1,_cnt do` +
        ` local _tg=_o[_pos];_pos+=1;` +
        ` if _tg==1 then` +
        ` local _ln=_rv();` +
        ` if _ln==0 then ${vConsts}[_ci]="" else local _t={};for _k=1,_ln do _t[_k]=${vChar}(_o[_pos]);_pos+=1 end;${vConsts}[_ci]=${vConcat}(_t) end` +
        ` elseif _tg==2 then` +
        ` local _ln=_rv();local _t={};for _k=1,_ln do _t[_k]=${vChar}(_o[_pos]);_pos+=1 end;${vConsts}[_ci]=${vTonum}(${vConcat}(_t))` +
        ` elseif _tg==3 then` +
        ` ${vConsts}[_ci]=(_o[_pos]==1);_pos+=1` +
        ` end` +
        ` end`,
      `_o=nil;${vBlob}=nil`,
      `return function(_x)return ${vConsts}[${vBxor}(_x,${idxKey})]end`
    );

    lines.push(`local ${runtime.decoderFnName}=(function() ${bodyParts.join(';')} end)()`);
  } else if (runtime.antiTamper) {
    // Standalone anti-tamper guard when script contains zero constants
    const guardBody = [
      'local _t1=function()end;local _t2=function()end',
      'if type(debug)=="table" and type(debug.info)=="function" then local _l1=debug.info(_t1,"l");local _l2=debug.info(_t2,"l");if type(_l1)=="number" and type(_l2)=="number" and _l1~=_l2 then error("",0) end end',
    ].join(';');
    lines.push(`(function() ${guardBody} end)()`);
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
  const banner = '--[[ Obfuscated with LuauShield AST Obfuscator ]]\n';

  if (minify) {
    return `${banner}return(function(...)${runtimeCode}${bodyCode} end)(...)`;
  }
  return `${banner}return (function(...)\n${runtimeCode}${bodyCode}\nend)(...)\n`;
}
