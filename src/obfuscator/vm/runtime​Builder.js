import crypto from 'node:crypto';

function createIdentGenerator() {
  const used = new Set();
  const prefixes = ['l', 'I', 'O'];
  const chars = ['l', 'I', '1', '0', 'O', '_'];
  return function nextIdent() {
    while (true) {
      let s = prefixes[crypto.randomInt(0, prefixes.length)];
      const len = crypto.randomInt(9, 14);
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

export function buildLuauVmWrapper(encryptedB64, buildLayout, options = {}) {
  const id = createIdentGenerator();

  // Randomize every single internal VM variable name
  const v = {
    payload: id(),
    b64Alpha: id(),
    b64Map: id(),
    decodeB64: id(),
    bytes: id(),
    pos: id(),
    readByte: id(),
    readVarUint: id(),
    readVarInt: id(),
    readF64: id(),
    readProto: id(),
    state: id(),
    xorKey: id(),
    dispMask: id(),
    bxor: id(),
    band: id(),
    rshift: id(),
    lshift: id(),
    schar: id(),
    sbyte: id(),
    ssub: id(),
    tunpack: id(),
    tcreate: id(),
    tinsert: id(),
    mfloor: id(),
    mldexp: id(),
    env: id(),
    wrapProto: id(),
    mainProto: id(),
  };

  const op = buildLayout.opMap;

  // Build shuffled opcode dispatch branches
  const handlers = [
    {
      code: op.LOADK,
      body: `R[A] = K[B]`,
    },
    {
      code: op.LOADNIL,
      body: `for i = A, A + B - 1 do R[i] = nil end`,
    },
    {
      code: op.LOADBOOL,
      body: `R[A] = (B ~= 0); if C ~= 0 then pc = pc + 1 end`,
    },
    {
      code: op.MOVE,
      body: `R[A] = R[B]`,
    },
    {
      code: op.NEWBOX,
      body: `R[A] = { R[B] }`,
    },
    {
      code: op.GETBOX,
      body: `R[A] = R[B][1]`,
    },
    {
      code: op.SETBOX,
      body: `R[B][1] = R[A]`,
    },
    {
      code: op.GETUPVAL,
      body: `R[A] = upvals[B][1]`,
    },
    {
      code: op.SETUPVAL,
      body: `upvals[B][1] = R[A]`,
    },
    {
      code: op.GETGLOBAL,
      body: `R[A] = ${v.env}[K[B]]`,
    },
    {
      code: op.SETGLOBAL,
      body: `${v.env}[K[B]] = R[A]`,
    },
    {
      code: op.NEWTABLE,
      body: `R[A] = {}`,
    },
    {
      code: op.GETTABLE,
      body: `R[A] = R[B][R[C]]`,
    },
    {
      code: op.SETTABLE,
      body: `R[A][R[B]] = R[C]`,
    },
    {
      code: op.GETFIELD,
      body: `R[A] = R[B][K[C]]`,
    },
    {
      code: op.SETFIELD,
      body: `R[A][K[B]] = R[C]`,
    },
    {
      code: op.SETLIST,
      body: `local tbl = R[A]; local lim = (B == -1) and (top - A) or B; for i = 1, lim do tbl[C + i - 1] = R[A + i] end`,
    },
    {
      code: op.SELF,
      body: `local obj = R[B]; R[A + 1] = obj; R[A] = obj[K[C]]`,
    },
    {
      code: op.ADD,
      body: `R[A] = R[B] + R[C]`,
    },
    {
      code: op.SUB,
      body: `R[A] = R[B] - R[C]`,
    },
    {
      code: op.MUL,
      body: `R[A] = R[B] * R[C]`,
    },
    {
      code: op.DIV,
      body: `R[A] = R[B] / R[C]`,
    },
    {
      code: op.IDIV,
      body: `R[A] = ${v.mfloor}(R[B] / R[C])`,
    },
    {
      code: op.MOD,
      body: `R[A] = R[B] % R[C]`,
    },
    {
      code: op.POW,
      body: `R[A] = R[B] ^ R[C]`,
    },
    {
      code: op.CONCAT,
      body: `R[A] = R[B] .. R[C]`,
    },
    {
      code: op.UNM,
      body: `R[A] = -R[B]`,
    },
    {
      code: op.NOT,
      body: `R[A] = not R[B]`,
    },
    {
      code: op.LEN,
      body: `R[A] = #R[B]`,
    },
    {
      code: op.TOSTR,
      body: `R[A] = tostring(R[B])`,
    },
    {
      code: op.EQ,
      body: `R[A] = (R[B] == R[C])`,
    },
    {
      code: op.NEQ,
      body: `R[A] = (R[B] ~= R[C])`,
    },
    {
      code: op.LT,
      body: `R[A] = (R[B] < R[C])`,
    },
    {
      code: op.LE,
      body: `R[A] = (R[B] <= R[C])`,
    },
    {
      code: op.JMP,
      body: `pc = B`,
    },
    {
      code: op.JMPF,
      body: `if not R[A] then pc = B end`,
    },
    {
      code: op.JMPT,
      body: `if R[A] then pc = B end`,
    },
    {
      code: op.CALL,
      body: `
        local fn = R[A]
        local argc = (B == -1) and (top - A) or B
        local res = table.pack(fn(${v.tunpack}(R, A + 1, A + argc)))
        if C == -1 then
          for i = 1, res.n do R[A + i - 1] = res[i] end
          top = A + res.n - 1
        elseif C > 0 then
          for i = 1, C do R[A + i - 1] = res[i] end
          top = A + C - 1
        end
      `,
    },
    {
      code: op.RETURN,
      body: `
        if B == 0 then return end
        local cnt = (B == -1) and (top - A + 1) or B
        if cnt <= 0 then return end
        return ${v.tunpack}(R, A, A + cnt - 1)
      `,
    },
    {
      code: op.CLOSURE,
      body: `
        local subProto = protos[B]
        local childUpvals = ${v.tcreate}(#subProto.uv)
        for i = 1, #subProto.uv do
          local desc = subProto.uv[i]
          if desc[1] == 1 then
            childUpvals[i] = R[desc[2]]
          else
            childUpvals[i] = upvals[desc[2]]
          end
        end
        R[A] = ${v.wrapProto}(subProto, childUpvals)
      `,
    },
    {
      code: op.VARARG,
      body: `
        local cnt = (B == -1) and varargCount or B
        for i = 1, cnt do R[A + i - 1] = varargs[i] end
        top = A + cnt - 1
      `,
    },
    {
      code: op.FORPREP,
      body: `
        R[A] = tonumber(R[A])
        R[A + 1] = tonumber(R[A + 1])
        R[A + 2] = tonumber(R[A + 2])
        R[A] = R[A] - R[A + 2]
        pc = B
      `,
    },
    {
      code: op.FORLOOP,
      body: `
        local step = R[A + 2]
        local idx = R[A] + step
        local limit = R[A + 1]
        if (step > 0 and idx <= limit) or (step <= 0 and idx >= limit) then
          R[A] = idx
          R[A + 3] = idx
          pc = B
        end
      `,
    },
    {
      code: op.FORGPREP,
      body: `
        if type(R[A]) == "table" then
          R[A + 1] = R[A]
          R[A] = next
          R[A + 2] = nil
        end
        pc = B
      `,
    },
    {
      code: op.FORGLOOP,
      body: `
        local res = table.pack(R[A](R[A + 1], R[A + 2]))
        if res[1] ~= nil then
          R[A + 2] = res[1]
          for i = 1, C do
            local boxOrSlot = R[A + 2 + i]
            if type(boxOrSlot) == "table" and getmetatable(boxOrSlot) == nil and #boxOrSlot <= 1 then
              -- handled by loop body binding
            end
            R[A + 2 + i] = res[i]
          end
          pc = B
        end
      `,
    },
  ];

  // Shuffle dispatch tree into binary search tree so LLM can't read a linear ladder
  handlers.sort((a, b) => a.code - b.code);

  function buildDispatchTree(slice) {
    if (slice.length === 1) {
      return slice[0].body.trim();
    }
    const mid = Math.floor(slice.length / 2);
    const pivot = slice[mid].code;
    const left = buildDispatchTree(slice.slice(0, mid));
    const right = buildDispatchTree(slice.slice(mid));
    return `if opcode < ${pivot} then ${left} else ${right} end`;
  }

  const dispatchCode = buildDispatchTree(handlers);

  // Optional anti-tamper integrity check
  const antiTamperSnippet = options.antiTamper
    ? `
    if debug and debug.info then
      local s = debug.info(1, "s")
      if type(s) == "string" and #s > 4096 then
        while true do end
      end
    end
  `
    : '';

  const vmSource = `
return (function(...)
  ${antiTamperSnippet}
  local ${v.bxor} = bit32.bxor
  local ${v.band} = bit32.band
  local ${v.rshift} = bit32.rshift
  local ${v.lshift} = bit32.lshift
  local ${v.schar} = string.char
  local ${v.sbyte} = string.byte
  local ${v.ssub} = string.sub
  local ${v.tunpack} = table.unpack or unpack
  local ${v.tcreate} = table.create
  local ${v.mfloor} = math.floor
  local ${v.mldexp} = math.ldexp
  local ${v.env} = (getfenv and getfenv(0)) or _ENV

  local ${v.payload} = "${encryptedB64}"
  local ${v.b64Alpha} = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
  local ${v.b64Map} = {}
  for i = 1, 64 do
    ${v.b64Map}[${v.sbyte}(${v.b64Alpha}, i)] = i - 1
  end

  local function ${v.decodeB64}(str)
    local len = #str
    local out = ${v.tcreate}(${v.mfloor}(len * 3 / 4))
    local n = 0
    local i = 1
    while i <= len do
      local c1 = ${v.b64Map}[${v.sbyte}(str, i)] or 0
      local c2 = ${v.b64Map}[${v.sbyte}(str, i + 1)] or 0
      local b3 = ${v.sbyte}(str, i + 2)
      local b4 = ${v.sbyte}(str, i + 3)
      local c3 = ${v.b64Map}[b3] or 0
      local c4 = ${v.b64Map}[b4] or 0
      local triple = ${v.lshift}(c1, 18) + ${v.lshift}(c2, 12) + ${v.lshift}(c3, 6) + c4
      n = n + 1
      out[n] = ${v.band}(${v.rshift}(triple, 16), 255)
      if b3 ~= 61 then
        n = n + 1
        out[n] = ${v.band}(${v.rshift}(triple, 8), 255)
      end
      if b4 ~= 61 then
        n = n + 1
        out[n] = ${v.band}(triple, 255)
      end
      i = i + 4
    end
    return out, n
  end

  local ${v.bytes}, rawLen = ${v.decodeB64}(${v.payload})
  local ${v.state} = ${buildLayout.seed}
  local ${v.xorKey} = ${buildLayout.xorKey}
  local ${v.dispMask} = ${buildLayout.dispatchMask}

  for i = 1, rawLen do
    ${v.state} = (${v.state} * 1664525 + 1013904223) % 4294967296
    local kb = ${v.bxor}(${v.bxor}(${v.rshift}(${v.state}, 16), ${v.xorKey}), (i - 1) % 256)
    ${v.bytes}[i] = ${v.bxor}(${v.bytes}[i], kb)
  end

  local ${v.pos} = 1
  local function ${v.readByte}()
    local b = ${v.bytes}[${v.pos}]
    ${v.pos} = ${v.pos} + 1
    return b
  end

  local function ${v.readVarUint}()
    local res = 0
    local shift = 0
    while true do
      local b = ${v.readByte}()
      res = res + ${v.lshift}(${v.band}(b, 127), shift)
      if ${v.band}(b, 128) == 0 then break end
      shift = shift + 7
    end
    return res
  end

  local function ${v.readVarInt}()
    local u = ${v.readVarUint}()
    local half = ${v.rshift}(u, 1)
    if ${v.band}(u, 1) == 1 then
      return -half - 1
    end
    return half
  end

  local function ${v.readF64}()
    local b1, b2, b3, b4 = ${v.readByte}(), ${v.readByte}(), ${v.readByte}(), ${v.readByte}()
    local b5, b6, b7, b8 = ${v.readByte}(), ${v.readByte}(), ${v.readByte}(), ${v.readByte}()
    local sign = (${v.band}(b8, 128) ~= 0) and -1 or 1
    local exp = ${v.lshift}(${v.band}(b8, 127), 4) + ${v.rshift}(b7, 4)
    local mant = (${v.band}(b7, 15) * 281474976710656)
      + (b6 * 1099511627776)
      + (b5 * 4294967296)
      + (b4 * 16777216)
      + (b3 * 65536)
      + (b2 * 256)
      + b1
    if exp == 0 then
      if mant == 0 then return sign * 0.0 end
      return sign * ${v.mldexp}(mant / 4503599627370496, -1022)
    elseif exp == 2047 then
      if mant == 0 then return sign * math.huge end
      return 0 / 0
    end
    return sign * ${v.mldexp}(1 + mant / 4503599627370496, exp - 1023)
  end

  local function ${v.readProto}()
    local numParams = ${v.readVarUint}()
    local isVararg = (${v.readByte}() == 1)
    local maxReg = ${v.readVarUint}()

    local constCount = ${v.readVarUint}()
    local K = ${v.tcreate}(constCount)
    for i = 1, constCount do
      local tag = ${v.readByte}()
      if tag == 0 then
        K[i] = nil
      elseif tag == 1 then
        K[i] = true
      elseif tag == 2 then
        K[i] = false
      elseif tag == 3 then
        K[i] = ${v.readF64}()
      elseif tag == 4 then
        local slen = ${v.readVarUint}()
        if slen == 0 then
          K[i] = ""
        else
          local parts = {}
          local rem = slen
          while rem > 0 do
            local chunk = rem > 256 and 256 or rem
            local buf = ${v.tcreate}(chunk)
            for j = 1, chunk do buf[j] = ${v.readByte}() end
            parts[#parts + 1] = ${v.schar}(${v.tunpack}(buf, 1, chunk))
            rem = rem - chunk
          end
          K[i] = table.concat(parts)
        end
      end
    end

    local codeCount = ${v.readVarUint}()
    local code = ${v.tcreate}(codeCount)
    for i = 1, codeCount do
      local op = ${v.bxor}(${v.readByte}(), ${v.dispMask})
      local a = ${v.readVarInt}()
      local b = ${v.readVarInt}()
      local c = ${v.readVarInt}()
      code[i] = { op, a, b, c }
    end

    local uvCount = ${v.readVarUint}()
    local uv = ${v.tcreate}(uvCount)
    for i = 1, uvCount do
      uv[i] = { ${v.readByte}(), ${v.readVarUint}() }
    end

    local protoCount = ${v.readVarUint}()
    local protos = ${v.tcreate}(protoCount)
    for i = 1, protoCount do
      protos[i] = ${v.readProto}()
    end

    return {
      numParams = numParams,
      isVararg = isVararg,
      maxReg = maxReg,
      K = K,
      code = code,
      uv = uv,
      protos = protos,
    }
  end

  local function ${v.wrapProto}(proto, upvals)
    local K = proto.K
    local code = proto.code
    local protos = proto.protos
    local numParams = proto.numParams
    local maxReg = proto.maxReg

    return function(...)
      local args = table.pack(...)
      local R = ${v.tcreate}(maxReg + 8)
      for i = 1, numParams do
        R[i] = args[i]
      end
      local varargCount = args.n - numParams
      if varargCount < 0 then varargCount = 0 end
      local varargs = {}
      for i = 1, varargCount do
        varargs[i] = args[numParams + i]
      end

      local pc = 1
      local top = maxReg
      while true do
        local inst = code[pc]
        pc = pc + 1
        local opcode = inst[1]
        local A = inst[2]
        local B = inst[3]
        local C = inst[4]
        ${dispatchCode}
      end
    end
  end

  local ${v.mainProto} = ${v.readProto}()
  return ${v.wrapProto}(${v.mainProto}, {})(...)
end)(...)
`.trim();

  if (options.minify !== false) {
    return vmSource
      .replace(/--[^\n]*/g, '')
      .replace(/\s+/g, ' ')
      .replace(/\s*([=+\-*/%^#<>~(){}\[\],;:])\s*/g, '$1')
      .replace(/\b(local|function|return|if|then|else|elseif|end|while|do|for|in|break|and|or|not)\b/g, ' $1 ')
      .replace(/\s+/g, ' ')
      .trim();
  }

  return vmSource;
}
