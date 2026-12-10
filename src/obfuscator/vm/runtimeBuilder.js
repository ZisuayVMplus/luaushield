import crypto from 'node:crypto';

function createIdentGenerator() {
  const used = new Set();
  const prefixes = ['l', 'I', 'O'];
  const chars = ['l', 'I', '1', '0', 'O', '_'];
  return function nextIdent() {
    while (true) {
      let s = prefixes[crypto.randomInt(0, prefixes.length)];
      const len = crypto.randomInt(10, 15);
      for (let i = 0; i < len; i++) {
        s += chars[crypto.randomInt(0, chars.length)];
      }
      if (!used.has(s)) {
        used.add(s);
        return s;
      }
    }
  };
}

/**
 * Turns any integer into a positive-operand arithmetic expression (never creates `--`)
 */
function obfNum(n) {
  const k = crypto.randomInt(1000, 95000);
  if (n >= 0) {
    return `(${n + k}-${k})`;
  }
  return `(${k}-${k - n})`;
}

function splitAndShufflePayload(str) {
  const chunkSize = Math.max(32, Math.min(256, Math.ceil(str.length / 40)));
  const rawChunks = [];
  for (let i = 0; i < str.length; i += chunkSize) {
    rawChunks.push(str.slice(i, i + chunkSize));
  }
  const indices = rawChunks.map((_, i) => i);
  for (let i = indices.length - 1; i > 0; i--) {
    const j = crypto.randomInt(0, i + 1);
    [indices[i], indices[j]] = [indices[j], indices[i]];
  }

  const shuffledChunks = new Array(rawChunks.length);
  const order = new Array(rawChunks.length);
  for (let pos = 0; pos < indices.length; pos++) {
    const origIdx = indices[pos];
    shuffledChunks[pos] = rawChunks[origIdx];
    order[origIdx] = pos + 1; // 1-based for Luau
  }

  const chunksLua = `{${shuffledChunks.map((c) => `"${c}"`).join(',')}}`;
  const orderLua = `{${order.join(',')}}`;
  return { chunksLua, orderLua };
}

export function buildLuauVmWrapper(encryptedB64, buildLayout, options = {}) {
  const id = createIdentGenerator();
  const S = buildLayout.protoSlots;

  // Randomize EVERY single identifier inside the entire VM runtime
  const v = {
    bxor: id(), band: id(), rshift: id(), lshift: id(),
    schar: id(), sbyte: id(), tunpack: id(), tpack: id(),
    tcreate: id(), tclear: id(), tconcat: id(), mfloor: id(),
    mldexp: id(), env: id(),
    chunks: id(), order: id(), rebuilt: id(), payload: id(),
    alphaEnc: id(), b64Map: id(), decodeB64: id(),
    bytes: id(), rawLen: id(),
    sbox: id(), invSbox: id(), sState: id(),
    state: id(), prev: id(), csum: id(), dispMask: id(),
    pos: id(), readByte: id(), readVarUint: id(), readVarInt: id(),
    readF64: id(), readProto: id(), wrapProto: id(), mainProto: id(),
  };

  // Runtime execution locals (inside wrapProto & dispatch loop)
  const L = {
    proto: id(), upvals: id(), K: id(), cOp: id(), cA: id(), cB: id(), cC: id(),
    protos: id(), numParams: id(), isVararg: id(), maxReg: id(),
    R: id(), varargs: id(), varargCount: id(), args: id(),
    pc: id(), top: id(), op: id(), A: id(), B: id(), C: id(),
    i: id(), t1: id(), t2: id(), t3: id(), t4: id(),
  };

  function getHandlerBody(slot) {
    if (slot.kind === 'decoy') {
      const decoys = [
        `${L.R}[${L.A}] = ${v.bxor}(${L.R}[${L.B}] or 0, ${L.R}[${L.C}] or 0)`,
        `local ${L.t1} = ${L.R}[${L.B}]; ${L.R}[${L.A}] = ${L.t1}`,
        `if ${L.A} < 0 then ${L.pc} = ${L.pc} + 1 end`,
        `${L.R}[${L.A}] = (${L.R}[${L.B}] == ${L.R}[${L.C}])`,
        `${L.R}[${L.A}] = (${L.R}[${L.B}] or 0) + (${L.R}[${L.C}] or 0)`,
        `${L.R}[${L.A}] = (${L.R}[${L.B}] or 0) - (${L.R}[${L.C}] or 0)`,
        `${L.R}[${L.A}] = not ${L.R}[${L.B}]`,
        `local ${L.t1} = ${L.K}[${L.B}]; ${L.R}[${L.A}] = ${L.t1}`,
        `${L.R}[${L.A}] = {}`,
        `local ${L.t1} = ${L.R}[${L.B}]; if ${L.t1} == nil then ${L.R}[${L.A}] = nil end`,
        `${L.R}[${L.A}] = ${v.band}(${L.R}[${L.B}] or 0, ${L.R}[${L.C}] or 0)`,
        `if ${L.R}[${L.A}] ~= ${L.R}[${L.A}] then ${L.pc} = ${L.B} end`,
        `${L.R}[${L.A}] = ${L.R}[${L.B}]`,
        `${L.top} = ${L.top}`,
      ];
      return decoys[slot.variant % decoys.length];
    }

    const alt = slot.variant === 1;
    switch (slot.name) {
      case 'LOADK':
        return alt
          ? `local ${L.t1} = ${L.K}[${L.B}]; ${L.R}[${L.A}] = ${L.t1}`
          : `${L.R}[${L.A}] = ${L.K}[${L.B}]`;
      case 'LOADNIL':
        return `for ${L.i} = ${L.A}, ${L.A} + ${L.B} - 1 do ${L.R}[${L.i}] = nil end`;
      case 'LOADBOOL':
        return `${L.R}[${L.A}] = (${L.B} ~= 0); if ${L.C} ~= 0 then ${L.pc} = ${L.pc} + 1 end`;
      case 'MOVE':
        return alt
          ? `local ${L.t1} = ${L.R}[${L.B}]; ${L.R}[${L.A}] = ${L.t1}`
          : `${L.R}[${L.A}] = ${L.R}[${L.B}]`;
      case 'NEWBOX':
        return `${L.R}[${L.A}] = { ${L.R}[${L.B}] }`;
      case 'GETBOX':
        return `${L.R}[${L.A}] = ${L.R}[${L.B}][1]`;
      case 'SETBOX':
        return `${L.R}[${L.B}][1] = ${L.R}[${L.A}]`;
      case 'GETUPVAL':
        return `${L.R}[${L.A}] = ${L.upvals}[${L.B}][1]`;
      case 'SETUPVAL':
        return `${L.upvals}[${L.B}][1] = ${L.R}[${L.A}]`;
      case 'GETGLOBAL':
        return alt
          ? `local ${L.t1} = ${L.K}[${L.B}]; ${L.R}[${L.A}] = ${v.env}[${L.t1}]`
          : `${L.R}[${L.A}] = ${v.env}[${L.K}[${L.B}]]`;
      case 'SETGLOBAL':
        return `${v.env}[${L.K}[${L.B}]] = ${L.R}[${L.A}]`;
      case 'NEWTABLE':
        return `${L.R}[${L.A}] = {}`;
      case 'GETTABLE':
        return `${L.R}[${L.A}] = ${L.R}[${L.B}][${L.R}[${L.C}]]`;
      case 'SETTABLE':
        return `${L.R}[${L.A}][${L.R}[${L.B}]] = ${L.R}[${L.C}]`;
      case 'GETFIELD':
        return alt
          ? `local ${L.t1} = ${L.R}[${L.B}]; ${L.R}[${L.A}] = ${L.t1}[${L.K}[${L.C}]]`
          : `${L.R}[${L.A}] = ${L.R}[${L.B}][${L.K}[${L.C}]]`;
      case 'SETFIELD':
        return alt
          ? `local ${L.t1} = ${L.R}[${L.A}]; ${L.t1}[${L.K}[${L.B}]] = ${L.R}[${L.C}]`
          : `${L.R}[${L.A}][${L.K}[${L.B}]] = ${L.R}[${L.C}]`;
      case 'SETLIST':
        return `local ${L.t1} = ${L.R}[${L.A}]; local ${L.t2} = (${L.B} == -1) and (${L.top} - ${L.A}) or ${L.B}; for ${L.i} = 1, ${L.t2} do ${L.t1}[${L.C} + ${L.i} - 1] = ${L.R}[${L.A} + ${L.i}] end`;
      case 'SELF':
        return alt
          ? `local ${L.t1} = ${L.R}[${L.B}]; ${L.R}[${L.A}] = ${L.t1}[${L.K}[${L.C}]]; ${L.R}[${L.A} + 1] = ${L.t1}`
          : `local ${L.t1} = ${L.R}[${L.B}]; ${L.R}[${L.A} + 1] = ${L.t1}; ${L.R}[${L.A}] = ${L.t1}[${L.K}[${L.C}]]`;
      case 'ADD':
        return alt
          ? `local ${L.t1} = ${L.R}[${L.B}]; ${L.R}[${L.A}] = ${L.t1} + ${L.R}[${L.C}]`
          : `${L.R}[${L.A}] = ${L.R}[${L.B}] + ${L.R}[${L.C}]`;
      case 'SUB':
        return alt
          ? `local ${L.t1} = ${L.R}[${L.B}]; ${L.R}[${L.A}] = ${L.t1} - ${L.R}[${L.C}]`
          : `${L.R}[${L.A}] = ${L.R}[${L.B}] - ${L.R}[${L.C}]`;
      case 'MUL':
        return alt
          ? `local ${L.t1} = ${L.R}[${L.B}]; ${L.R}[${L.A}] = ${L.t1} * ${L.R}[${L.C}]`
          : `${L.R}[${L.A}] = ${L.R}[${L.B}] * ${L.R}[${L.C}]`;
      case 'DIV':
        return `${L.R}[${L.A}] = ${L.R}[${L.B}] / ${L.R}[${L.C}]`;
      case 'IDIV':
        return `${L.R}[${L.A}] = ${v.mfloor}(${L.R}[${L.B}] / ${L.R}[${L.C}])`;
      case 'MOD':
        return `${L.R}[${L.A}] = ${L.R}[${L.B}] % ${L.R}[${L.C}]`;
      case 'POW':
        return `${L.R}[${L.A}] = ${L.R}[${L.B}] ^ ${L.R}[${L.C}]`;
      case 'CONCAT':
        return `${L.R}[${L.A}] = ${L.R}[${L.B}] .. ${L.R}[${L.C}]`;
      case 'UNM':
        return `${L.R}[${L.A}] = -${L.R}[${L.B}]`;
      case 'NOT':
        return `${L.R}[${L.A}] = not ${L.R}[${L.B}]`;
      case 'LEN':
        return `${L.R}[${L.A}] = #${L.R}[${L.B}]`;
      case 'TOSTR':
        return `${L.R}[${L.A}] = tostring(${L.R}[${L.B}])`;
      case 'EQ':
        return `${L.R}[${L.A}] = (${L.R}[${L.B}] == ${L.R}[${L.C}])`;
      case 'NEQ':
        return `${L.R}[${L.A}] = (${L.R}[${L.B}] ~= ${L.R}[${L.C}])`;
      case 'LT':
        return `${L.R}[${L.A}] = (${L.R}[${L.B}] < ${L.R}[${L.C}])`;
      case 'LE':
        return `${L.R}[${L.A}] = (${L.R}[${L.B}] <= ${L.R}[${L.C}])`;
      case 'JMP':
        return alt ? `local ${L.t1} = ${L.B}; ${L.pc} = ${L.t1}` : `${L.pc} = ${L.B}`;
      case 'JMPF':
        return alt
          ? `if ${L.R}[${L.A}] then else ${L.pc} = ${L.B} end`
          : `if not ${L.R}[${L.A}] then ${L.pc} = ${L.B} end`;
      case 'JMPT':
        return `if ${L.R}[${L.A}] then ${L.pc} = ${L.B} end`;
      case 'CALL':
        return `
          local ${L.t1} = ${L.R}[${L.A}]
          if ${L.C} == 1 then
            if ${L.B} == 0 then
              ${L.R}[${L.A}] = ${L.t1}()
            elseif ${L.B} == 1 then
              ${L.R}[${L.A}] = ${L.t1}(${L.R}[${L.A} + 1])
            elseif ${L.B} == 2 then
              ${L.R}[${L.A}] = ${L.t1}(${L.R}[${L.A} + 1], ${L.R}[${L.A} + 2])
            elseif ${L.B} == 3 then
              ${L.R}[${L.A}] = ${L.t1}(${L.R}[${L.A} + 1], ${L.R}[${L.A} + 2], ${L.R}[${L.A} + 3])
            elseif ${L.B} == 4 then
              ${L.R}[${L.A}] = ${L.t1}(${L.R}[${L.A} + 1], ${L.R}[${L.A} + 2], ${L.R}[${L.A} + 3], ${L.R}[${L.A} + 4])
            else
              local ${L.t2} = (${L.B} == -1) and (${L.top} - ${L.A}) or ${L.B}
              ${L.R}[${L.A}] = ${L.t1}(${v.tunpack}(${L.R}, ${L.A} + 1, ${L.A} + ${L.t2}))
            end
            ${L.top} = ${L.A}
          elseif ${L.C} == 0 then
            if ${L.B} == 0 then
              ${L.t1}()
            elseif ${L.B} == 1 then
              ${L.t1}(${L.R}[${L.A} + 1])
            elseif ${L.B} == 2 then
              ${L.t1}(${L.R}[${L.A} + 1], ${L.R}[${L.A} + 2])
            elseif ${L.B} == 3 then
              ${L.t1}(${L.R}[${L.A} + 1], ${L.R}[${L.A} + 2], ${L.R}[${L.A} + 3])
            elseif ${L.B} == 4 then
              ${L.t1}(${L.R}[${L.A} + 1], ${L.R}[${L.A} + 2], ${L.R}[${L.A} + 3], ${L.R}[${L.A} + 4])
            else
              local ${L.t2} = (${L.B} == -1) and (${L.top} - ${L.A}) or ${L.B}
              ${L.t1}(${v.tunpack}(${L.R}, ${L.A} + 1, ${L.A} + ${L.t2}))
            end
          else
            local ${L.t2} = (${L.B} == -1) and (${L.top} - ${L.A}) or ${L.B}
            local ${L.t3} = ${v.tpack}(${L.t1}(${v.tunpack}(${L.R}, ${L.A} + 1, ${L.A} + ${L.t2})))
            if ${L.C} == -1 then
              for ${L.i} = 1, ${L.t3}.n do ${L.R}[${L.A} + ${L.i} - 1] = ${L.t3}[${L.i}] end
              ${L.top} = ${L.A} + ${L.t3}.n - 1
            else
              for ${L.i} = 1, ${L.C} do ${L.R}[${L.A} + ${L.i} - 1] = ${L.t3}[${L.i}] end
              ${L.top} = ${L.A} + ${L.C} - 1
            end
          end
        `;
      case 'RETURN':
        return `
          if ${L.B} == 0 then
            if ${v.tclear} then ${v.tclear}(${L.R}); ${L.proto}[${S.pool}] = ${L.R} end
            return
          elseif ${L.B} == 1 then
            local ${L.t1} = ${L.R}[${L.A}]
            if ${v.tclear} then ${v.tclear}(${L.R}); ${L.proto}[${S.pool}] = ${L.R} end
            return ${L.t1}
          end
          local ${L.t2} = (${L.B} == -1) and (${L.top} - ${L.A} + 1) or ${L.B}
          if ${L.t2} <= 0 then
            if ${v.tclear} then ${v.tclear}(${L.R}); ${L.proto}[${S.pool}] = ${L.R} end
            return
          end
          return ${v.tunpack}(${L.R}, ${L.A}, ${L.A} + ${L.t2} - 1)
        `;
      case 'CLOSURE':
        return `
          local ${L.t1} = ${L.protos}[${L.B}]
          local ${L.t2} = ${L.t1}[${S.uv}]
          local ${L.t3} = #${L.t2}
          if ${L.t3} == 0 then
            ${L.R}[${L.A}] = ${v.wrapProto}(${L.t1}, nil)
          else
            local ${L.t4} = ${v.tcreate}(${L.t3})
            for ${L.i} = 1, ${L.t3} do
              local ${L.t1} = ${L.t2}[${L.i}]
              if ${L.t1}[1] == 1 then
                ${L.t4}[${L.i}] = ${L.R}[${L.t1}[2]]
              else
                ${L.t4}[${L.i}] = ${L.upvals}[${L.t1}[2]]
              end
            end
            ${L.R}[${L.A}] = ${v.wrapProto}(${L.protos}[${L.B}], ${L.t4})
          end
        `;
      case 'VARARG':
        return `
          local ${L.t1} = (${L.B} == -1) and ${L.varargCount} or ${L.B}
          for ${L.i} = 1, ${L.t1} do ${L.R}[${L.A} + ${L.i} - 1] = ${L.varargs}[${L.i}] end
          ${L.top} = ${L.A} + ${L.t1} - 1
        `;
      case 'FORPREP':
        return `
          ${L.R}[${L.A}] = tonumber(${L.R}[${L.A}])
          ${L.R}[${L.A} + 1] = tonumber(${L.R}[${L.A} + 1])
          ${L.R}[${L.A} + 2] = tonumber(${L.R}[${L.A} + 2])
          ${L.R}[${L.A}] = ${L.R}[${L.A}] - ${L.R}[${L.A} + 2]
          ${L.pc} = ${L.B}
        `;
      case 'FORLOOP':
        return `
          local ${L.t1} = ${L.R}[${L.A} + 2]
          local ${L.t2} = ${L.R}[${L.A}] + ${L.t1}
          local ${L.t3} = ${L.R}[${L.A} + 1]
          if (${L.t1} > 0 and ${L.t2} <= ${L.t3}) or (${L.t1} <= 0 and ${L.t2} >= ${L.t3}) then
            ${L.R}[${L.A}] = ${L.t2}
            ${L.R}[${L.A} + 3] = ${L.t2}
            ${L.pc} = ${L.B}
          end
        `;
      case 'FORGPREP':
        return `
          if type(${L.R}[${L.A}]) == "table" then
            local ${L.t1} = getmetatable(${L.R}[${L.A}])
            if type(${L.t1}) == "table" and ${L.t1}.__iter then
              ${L.R}[${L.A}], ${L.R}[${L.A} + 1], ${L.R}[${L.A} + 2] = ${L.t1}.__iter(${L.R}[${L.A}])
            else
              ${L.R}[${L.A} + 1] = ${L.R}[${L.A}]
              ${L.R}[${L.A}] = next
              ${L.R}[${L.A} + 2] = nil
            end
          end
          ${L.pc} = ${L.B}
        `;
      case 'FORGLOOP':
        return `
          if ${L.C} == 2 then
            local ${L.t1}, ${L.t2} = ${L.R}[${L.A}](${L.R}[${L.A} + 1], ${L.R}[${L.A} + 2])
            if ${L.t1} ~= nil then
              ${L.R}[${L.A} + 2] = ${L.t1}
              ${L.R}[${L.A} + 3] = ${L.t1}
              ${L.R}[${L.A} + 4] = ${L.t2}
              ${L.pc} = ${L.B}
            end
          elseif ${L.C} == 1 then
            local ${L.t1} = ${L.R}[${L.A}](${L.R}[${L.A} + 1], ${L.R}[${L.A} + 2])
            if ${L.t1} ~= nil then
              ${L.R}[${L.A} + 2] = ${L.t1}
              ${L.R}[${L.A} + 3] = ${L.t1}
              ${L.pc} = ${L.B}
            end
          else
            local ${L.t1} = ${v.tpack}(${L.R}[${L.A}](${L.R}[${L.A} + 1], ${L.R}[${L.A} + 2]))
            if ${L.t1}[1] ~= nil then
              ${L.R}[${L.A} + 2] = ${L.t1}[1]
              for ${L.i} = 1, ${L.C} do ${L.R}[${L.A} + 2 + ${L.i}] = ${L.t1}[${L.i}] end
              ${L.pc} = ${L.B}
            end
          end
        `;
      default:
        throw new Error(`No handler for opcode ${slot.name}`);
    }
  }

  const handlers = buildLayout.allSlots
    .map((slot) => ({ code: slot.id, body: getHandlerBody(slot) }))
    .sort((a, b) => a.code - b.code);

  function buildDispatchTree(slice) {
    if (slice.length === 1) return slice[0].body.trim();
    const mid = Math.floor(slice.length / 2);
    const pivot = slice[mid].code;
    const left = buildDispatchTree(slice.slice(0, mid));
    const right = buildDispatchTree(slice.slice(mid));
    return `if ${L.op} < ${obfNum(pivot)} then ${left} else ${right} end`;
  }

  const dispatchCode = buildDispatchTree(handlers);

  // Local names for decoder & readProto
  const D = {
    str: id(), len: id(), out: id(), n: id(), i: id(), j: id(),
    c1: id(), c2: id(), c3: id(), c4: id(), b3: id(), b4: id(), tr: id(),
    b: id(), res: id(), sh: id(), u: id(), h: id(),
    b1: id(), b2: id(), b5: id(), b6: id(), b7: id(), b8: id(),
    sg: id(), ex: id(), mn: id(),
    k1: id(), k2: id(), kb: id(), cb: id(), tmp: id(),
    pNum: id(), pVar: id(), pMax: id(),
    cnt: id(), K: id(), tag: id(), sl: id(), pts: id(), rm: id(), ch: id(), bf: id(), pidx: id(), sk: id(),
    cOp: id(), cA: id(), cB: id(), cC: id(), om: id(), ro: id(),
    uv: id(), pr: id(), outP: id(),
  };

  // Build shuffled readProto header code
  const headerCode = buildLayout.headerOrder
    .map((f) => {
      if (f === 'numParams') return `local ${D.pNum} = ${v.readVarUint}()`;
      if (f === 'isVararg') return `local ${D.pVar} = (${v.readByte}() == 1)`;
      return `local ${D.pMax} = ${v.readVarUint}()`;
    })
    .join('\n');

  // Build shuffled readProto sections code
  const { tags } = buildLayout;
  const sectionsCode = buildLayout.sectionOrder
    .map((sec) => {
      if (sec === 'consts') {
        return `
          local ${D.cnt} = ${v.readVarUint}()
          local ${D.K} = ${v.tcreate}(${D.cnt})
          for ${D.i} = 1, ${D.cnt} do
            local ${D.tag} = ${v.readByte}()
            if ${D.tag} == ${obfNum(tags.nil)} then
              ${D.K}[${D.i}] = nil
            elseif ${D.tag} == ${obfNum(tags.true)} then
              ${D.K}[${D.i}] = true
            elseif ${D.tag} == ${obfNum(tags.false)} then
              ${D.K}[${D.i}] = false
            elseif ${D.tag} == ${obfNum(tags.num)} then
              ${D.K}[${D.i}] = ${v.readF64}()
            elseif ${D.tag} == ${obfNum(tags.str)} then
              local ${D.sl} = ${v.readVarUint}()
              if ${D.sl} == 0 then
                ${D.K}[${D.i}] = ""
              else
                local ${D.pts} = {}
                local ${D.rm} = ${D.sl}
                local ${D.pidx} = 0
                while ${D.rm} > 0 do
                  local ${D.ch} = ${D.rm} > 256 and 256 or ${D.rm}
                  local ${D.bf} = ${v.tcreate}(${D.ch})
                  for ${D.j} = 1, ${D.ch} do
                    local ${D.sk} = (${obfNum(buildLayout.strKey)} + ${D.i} * ${obfNum(buildLayout.strIdxStep)} + ${D.pidx} * ${obfNum(buildLayout.strPosStep)}) % 256
                    ${D.bf}[${D.j}] = ${v.bxor}(${v.readByte}(), ${D.sk})
                    ${D.pidx} = ${D.pidx} + 1
                  end
                  ${D.pts}[#${D.pts} + 1] = ${v.schar}(${v.tunpack}(${D.bf}, 1, ${D.ch}))
                  ${D.rm} = ${D.rm} - ${D.ch}
                end
                ${D.K}[${D.i}] = ${v.tconcat}(${D.pts})
              end
            end
          end
        `;
      }
      if (sec === 'code') {
        return `
          local ${D.cnt} = ${v.readVarUint}()
          local ${D.cOp} = ${v.tcreate}(${D.cnt})
          local ${D.cA} = ${v.tcreate}(${D.cnt})
          local ${D.cB} = ${v.tcreate}(${D.cnt})
          local ${D.cC} = ${v.tcreate}(${D.cnt})
          for ${D.i} = 1, ${D.cnt} do
            local ${D.om} = (${v.dispMask} + ((${D.i} * ${obfNum(buildLayout.opStep)}) % 256)) % 256
            ${D.cOp}[${D.i}] = ${v.bxor}(${v.readByte}(), ${D.om})
            local ${D.ro} = (${D.i} * ${obfNum(buildLayout.argStep)}) % 127
            ${D.cA}[${D.i}] = ${v.readVarInt}() - ${obfNum(buildLayout.aOff)} - ${D.ro}
            ${D.cB}[${D.i}] = ${v.readVarInt}() - ${obfNum(buildLayout.bOff)} + ${D.ro}
            ${D.cC}[${D.i}] = ${v.readVarInt}() - ${obfNum(buildLayout.cOff)} - ((${D.ro} * 3) % 97)
          end
        `;
      }
      if (sec === 'upvalues') {
        return `
          local ${D.cnt} = ${v.readVarUint}()
          local ${D.uv} = ${v.tcreate}(${D.cnt})
          for ${D.i} = 1, ${D.cnt} do
            ${D.uv}[${D.i}] = { ${v.readByte}(), ${v.readVarUint}() }
          end
        `;
      }
      return `
        local ${D.cnt} = ${v.readVarUint}()
        local ${D.pr} = ${v.tcreate}(${D.cnt})
        for ${D.i} = 1, ${D.cnt} do
          ${D.pr}[${D.i}] = ${v.readProto}()
        end
      `;
    })
    .join('\n');

  const padByte = buildLayout.b64Pad.charCodeAt(0);
  const alphaBytesLua = `{${buildLayout.b64Alphabet
    .split('')
    .map((ch) => ch.charCodeAt(0) ^ buildLayout.alphaXorKey)
    .join(',')}}`;
  const { chunksLua, orderLua } = splitAndShufflePayload(encryptedB64);

  const CHUNKS_TOKEN = '__LS_CHUNKS_TOKEN__';
  const ORDER_TOKEN = '__LS_ORDER_TOKEN__';
  const ALPHA_BYTES_TOKEN = '__LS_ALPHA_TOKEN__';

  const vmSource = `
return (function(...)
  local ${v.bxor} = bit32.bxor
  local ${v.band} = bit32.band
  local ${v.rshift} = bit32.rshift
  local ${v.lshift} = bit32.lshift
  local ${v.schar} = string.char
  local ${v.sbyte} = string.byte
  local ${v.tunpack} = table.unpack or unpack
  local ${v.tpack} = table.pack
  local ${v.tcreate} = table.create
  local ${v.tclear} = table.clear
  local ${v.tconcat} = table.concat
  local ${v.mfloor} = math.floor
  local ${v.mldexp} = math.ldexp
  local ${v.env} = (getfenv and getfenv(1)) or _ENV

  local ${v.chunks} = ${CHUNKS_TOKEN}
  local ${v.order} = ${ORDER_TOKEN}
  local ${v.rebuilt} = ${v.tcreate}(#${v.order})
  for ${D.i} = 1, #${v.order} do
    ${v.rebuilt}[${D.i}] = ${v.chunks}[${v.order}[${D.i}]]
  end
  local ${v.payload} = ${v.tconcat}(${v.rebuilt})

  local ${v.alphaEnc} = ${ALPHA_BYTES_TOKEN}
  local ${v.b64Map} = {}
  for ${D.i} = 1, 64 do
    ${v.b64Map}[${v.bxor}(${v.alphaEnc}[${D.i}], ${obfNum(buildLayout.alphaXorKey)})] = ${D.i} - 1
  end

  local function ${v.decodeB64}(${D.str})
    local ${D.len} = #${D.str}
    local ${D.out} = ${v.tcreate}(${v.mfloor}(${D.len} * 3 / 4))
    local ${D.n} = 0
    local ${D.i} = 1
    while ${D.i} <= ${D.len} do
      local ${D.c1} = ${v.b64Map}[${v.sbyte}(${D.str}, ${D.i})] or 0
      local ${D.c2} = ${v.b64Map}[${v.sbyte}(${D.str}, ${D.i} + 1)] or 0
      local ${D.b3} = ${v.sbyte}(${D.str}, ${D.i} + 2)
      local ${D.b4} = ${v.sbyte}(${D.str}, ${D.i} + 3)
      local ${D.c3} = ${v.b64Map}[${D.b3}] or 0
      local ${D.c4} = ${v.b64Map}[${D.b4}] or 0
      local ${D.tr} = ${v.lshift}(${D.c1}, 18) + ${v.lshift}(${D.c2}, 12) + ${v.lshift}(${D.c3}, 6) + ${D.c4}
      ${D.n} = ${D.n} + 1
      ${D.out}[${D.n}] = ${v.band}(${v.rshift}(${D.tr}, 16), 255)
      if ${D.b3} ~= ${obfNum(padByte)} then
        ${D.n} = ${D.n} + 1
        ${D.out}[${D.n}] = ${v.band}(${v.rshift}(${D.tr}, 8), 255)
      end
      if ${D.b4} ~= ${obfNum(padByte)} then
        ${D.n} = ${D.n} + 1
        ${D.out}[${D.n}] = ${v.band}(${D.tr}, 255)
      end
      ${D.i} = ${D.i} + 4
    end
    return ${D.out}, ${D.n}
  end

  local ${v.bytes}, ${v.rawLen} = ${v.decodeB64}(${v.payload})

  local ${v.sbox} = ${v.tcreate}(256)
  for ${D.i} = 1, 256 do ${v.sbox}[${D.i}] = ${D.i} - 1 end
  local ${v.sState} = ${obfNum(buildLayout.sboxSeed)}
  for ${D.i} = 256, 2, -1 do
    ${v.sState} = (${v.sState} * ${obfNum(buildLayout.sboxMul)} + ${obfNum(buildLayout.sboxInc)}) % 4294967296
    local ${D.j} = (${v.sState} % ${D.i}) + 1
    local ${D.tmp} = ${v.sbox}[${D.i}]
    ${v.sbox}[${D.i}] = ${v.sbox}[${D.j}]
    ${v.sbox}[${D.j}] = ${D.tmp}
  end
  local ${v.invSbox} = ${v.tcreate}(256)
  for ${D.i} = 1, 256 do
    ${v.invSbox}[${v.sbox}[${D.i}] + 1] = ${D.i} - 1
  end

  local ${v.state} = ${obfNum(buildLayout.streamSeed)}
  local ${v.prev} = ${obfNum(buildLayout.iv)}
  local ${v.csum} = 0
  for ${D.i} = 1, ${v.rawLen} do
    ${v.state} = (${v.state} * ${obfNum(buildLayout.streamMul)} + ${obfNum(buildLayout.streamInc)}) % 4294967296
    local ${D.k1} = ${v.band}(${v.rshift}(${v.state}, 16), 255)
    local ${D.k2} = ((${D.i} - 1) * ${obfNum(buildLayout.stepMul)}) % 256
    local ${D.kb} = ${v.bxor}(${v.bxor}(${D.k1}, ${obfNum(buildLayout.xorKey)}), ${v.bxor}(${v.prev}, ${D.k2}))
    local ${D.cb} = ${v.bytes}[${D.i}]
    ${v.prev} = ${D.cb}
    local ${D.b} = ${v.invSbox}[${v.bxor}(${D.cb}, ${D.kb}) + 1]
    ${v.bytes}[${D.i}] = ${D.b}
    ${v.csum} = (${v.csum} + ${D.b} * (((${D.i} - 1) % 17) + 1)) % 256
  end
  local ${v.dispMask} = ${v.bxor}(${obfNum(buildLayout.storedDispMask)}, ${v.csum})

  local ${v.pos} = 1
  local function ${v.readByte}()
    local ${D.b} = ${v.bytes}[${v.pos}]
    ${v.pos} = ${v.pos} + 1
    return ${D.b}
  end

  local function ${v.readVarUint}()
    local ${D.res} = 0
    local ${D.sh} = 0
    while true do
      local ${D.b} = ${v.readByte}()
      ${D.res} = ${D.res} + ${v.lshift}(${v.band}(${D.b}, 127), ${D.sh})
      if ${v.band}(${D.b}, 128) == 0 then break end
      ${D.sh} = ${D.sh} + 7
    end
    return ${D.res}
  end

  local function ${v.readVarInt}()
    local ${D.u} = ${v.readVarUint}()
    local ${D.h} = ${v.rshift}(${D.u}, 1)
    if ${v.band}(${D.u}, 1) == 1 then
      return -${D.h} - 1
    end
    return ${D.h}
  end

  local function ${v.readF64}()
    local ${D.b1}, ${D.b2}, ${D.b3}, ${D.b4} = ${v.readByte}(), ${v.readByte}(), ${v.readByte}(), ${v.readByte}()
    local ${D.b5}, ${D.b6}, ${D.b7}, ${D.b8} = ${v.readByte}(), ${v.readByte}(), ${v.readByte}(), ${v.readByte}()
    local ${D.sg} = (${v.band}(${D.b8}, 128) ~= 0) and -1 or 1
    local ${D.ex} = ${v.lshift}(${v.band}(${D.b8}, 127), 4) + ${v.rshift}(${D.b7}, 4)
    local ${D.mn} = (${v.band}(${D.b7}, 15) * 281474976710656)
      + (${D.b6} * 1099511627776)
      + (${D.b5} * 4294967296)
      + (${D.b4} * 16777216)
      + (${D.b3} * 65536)
      + (${D.b2} * 256)
      + ${D.b1}
    if ${D.ex} == 0 then
      if ${D.mn} == 0 then return ${D.sg} * 0.0 end
      return ${D.sg} * ${v.mldexp}(${D.mn} / 4503599627370496, -1022)
    elseif ${D.ex} == 2047 then
      if ${D.mn} == 0 then return ${D.sg} * math.huge end
      return 0 / 0
    end
    return ${D.sg} * ${v.mldexp}(1 + ${D.mn} / 4503599627370496, ${D.ex} - 1023)
  end

  local function ${v.readProto}()
    ${headerCode}
    ${sectionsCode}
    local ${D.outP} = ${v.tcreate}(11)
    ${D.outP}[${S.numParams}] = ${D.pNum}
    ${D.outP}[${S.isVararg}] = ${D.pVar}
    ${D.outP}[${S.maxReg}] = ${D.pMax}
    ${D.outP}[${S.K}] = ${D.K}
    ${D.outP}[${S.cOp}] = ${D.cOp}
    ${D.outP}[${S.cA}] = ${D.cA}
    ${D.outP}[${S.cB}] = ${D.cB}
    ${D.outP}[${S.cC}] = ${D.cC}
    ${D.outP}[${S.uv}] = ${D.uv}
    ${D.outP}[${S.protos}] = ${D.pr}
    return ${D.outP}
  end

  local function ${v.wrapProto}(${L.proto}, ${L.upvals})
    local ${L.K} = ${L.proto}[${S.K}]
    local ${L.cOp} = ${L.proto}[${S.cOp}]
    local ${L.cA} = ${L.proto}[${S.cA}]
    local ${L.cB} = ${L.proto}[${S.cB}]
    local ${L.cC} = ${L.proto}[${S.cC}]
    local ${L.protos} = ${L.proto}[${S.protos}]
    local ${L.numParams} = ${L.proto}[${S.numParams}]
    local ${L.isVararg} = ${L.proto}[${S.isVararg}]
    local ${L.maxReg} = ${L.proto}[${S.maxReg}]

    return function(...)
      local ${L.R} = ${L.proto}[${S.pool}]
      if ${L.R} then
        ${L.proto}[${S.pool}] = nil
      else
        ${L.R} = ${v.tcreate}(${L.maxReg} + 16)
      end

      local ${L.varargs}
      local ${L.varargCount} = 0
      if not ${L.isVararg} then
        if ${L.numParams} == 1 then
          ${L.R}[1] = ...
        elseif ${L.numParams} == 2 then
          ${L.R}[1], ${L.R}[2] = ...
        elseif ${L.numParams} == 3 then
          ${L.R}[1], ${L.R}[2], ${L.R}[3] = ...
        elseif ${L.numParams} == 4 then
          ${L.R}[1], ${L.R}[2], ${L.R}[${3}], ${L.R}[4] = ...
        elseif ${L.numParams} > 4 then
          local ${L.args} = ${v.tpack}(...)
          for ${L.i} = 1, ${L.numParams} do ${L.R}[${L.i}] = ${L.args}[${L.i}] end
        end
      else
        local ${L.args} = ${v.tpack}(...)
        for ${L.i} = 1, ${L.numParams} do ${L.R}[${L.i}] = ${L.args}[${L.i}] end
        ${L.varargCount} = ${L.args}.n - ${L.numParams}
        if ${L.varargCount} < 0 then ${L.varargCount} = 0 end
        ${L.varargs} = ${v.tcreate}(${L.varargCount})
        for ${L.i} = 1, ${L.varargCount} do
          ${L.varargs}[${L.i}] = ${L.args}[${L.numParams} + ${L.i}]
        end
      end

      local ${L.pc} = 1
      local ${L.top} = ${L.maxReg}
      while true do
        local ${L.op} = ${L.cOp}[${L.pc}]
        local ${L.A} = ${L.cA}[${L.pc}]
        local ${L.B} = ${L.cB}[${L.pc}]
        local ${L.C} = ${L.cC}[${L.pc}]
        ${L.pc} = ${L.pc} + 1
        ${dispatchCode}
      end
    end
  end

  local ${v.mainProto} = ${v.readProto}()
  return ${v.wrapProto}(${v.mainProto}, nil)(...)
end)(...)
`.trim();

  let output = vmSource;
  if (options.minify !== false) {
    output = output
      .replace(/--[^\n]*/g, '')
      .replace(/\s+/g, ' ')
      .replace(/\s*([=+\-*/%^#<>~(){}\[\],;:])\s*/g, '$1')
      .replace(/\b(local|function|return|if|then|else|elseif|end|while|do|for|in|break|and|or|not)\b/g, ' $1 ')
      .replace(/\s+/g, ' ')
      .trim();
  }

  return output
    .replace(CHUNKS_TOKEN, () => chunksLua)
    .replace(ORDER_TOKEN, () => orderLua)
    .replace(ALPHA_BYTES_TOKEN, () => alphaBytesLua);
}
