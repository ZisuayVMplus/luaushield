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
    tunpack: id(),
    tpack: id(),
    tcreate: id(),
    tclear: id(),
    tconcat: id(),
    mfloor: id(),
    mldexp: id(),
    env: id(),
    wrapProto: id(),
    mainProto: id(),
  };

  const op = buildLayout.opMap;

  const handlers = [
    { code: op.LOADK, body: `R[A] = K[B]` },
    { code: op.LOADNIL, body: `for i = A, A + B - 1 do R[i] = nil end` },
    { code: op.LOADBOOL, body: `R[A] = (B ~= 0); if C ~= 0 then pc = pc + 1 end` },
    { code: op.MOVE, body: `R[A] = R[B]` },
    { code: op.NEWBOX, body: `R[A] = { R[B] }` },
    { code: op.GETBOX, body: `R[A] = R[B][1]` },
    { code: op.SETBOX, body: `R[B][1] = R[A]` },
    { code: op.GETUPVAL, body: `R[A] = upvals[B][1]` },
    { code: op.SETUPVAL, body: `upvals[B][1] = R[A]` },
    { code: op.GETGLOBAL, body: `R[A] = ${v.env}[K[B]]` },
    { code: op.SETGLOBAL, body: `${v.env}[K[B]] = R[A]` },
    { code: op.NEWTABLE, body: `R[A] = {}` },
    { code: op.GETTABLE, body: `R[A] = R[B][R[C]]` },
    { code: op.SETTABLE, body: `R[A][R[B]] = R[C]` },
    { code: op.GETFIELD, body: `R[A] = R[B][K[C]]` },
    { code: op.SETFIELD, body: `R[A][K[B]] = R[C]` },
    {
      code: op.SETLIST,
      body: `local tbl = R[A]; local lim = (B == -1) and (top - A) or B; for i = 1, lim do tbl[C + i - 1] = R[A + i] end`,
    },
    { code: op.SELF, body: `local obj = R[B]; R[A + 1] = obj; R[A] = obj[K[C]]` },
    { code: op.ADD, body: `R[A] = R[B] + R[C]` },
    { code: op.SUB, body: `R[A] = R[B] - R[C]` },
    { code: op.MUL, body: `R[A] = R[B] * R[C]` },
    { code: op.DIV, body: `R[A] = R[B] / R[C]` },
    { code: op.IDIV, body: `R[A] = ${v.mfloor}(R[B] / R[C])` },
    { code: op.MOD, body: `R[A] = R[B] % R[C]` },
    { code: op.POW, body: `R[A] = R[B] ^ R[C]` },
    { code: op.CONCAT, body: `R[A] = R[B] .. R[C]` },
    { code: op.UNM, body: `R[A] = -R[B]` },
    { code: op.NOT, body: `R[A] = not R[B]` },
    { code: op.LEN, body: `R[A] = #R[B]` },
    { code: op.TOSTR, body: `R[A] = tostring(R[B])` },
    { code: op.EQ, body: `R[A] = (R[B] == R[C])` },
    { code: op.NEQ, body: `R[A] = (R[B] ~= R[C])` },
    { code: op.LT, body: `R[A] = (R[B] < R[C])` },
    { code: op.LE, body: `R[A] = (R[B] <= R[C])` },
    { code: op.JMP, body: `pc = B` },
    { code: op.JMPF, body: `if not R[A] then pc = B end` },
    { code: op.JMPT, body: `if R[A] then pc = B end` },
    {
      code: op.CALL,
      body: `
        local fn = R[A]
        if C == 1 then
          if B == 0 then
            R[A] = fn()
          elseif B == 1 then
            R[A] = fn(R[A + 1])
          elseif B == 2 then
            R[A] = fn(R[A + 1], R[A + 2])
          elseif B == 3 then
            R[A] = fn(R[A + 1], R[A + 2], R[A + 3])
          elseif B == 4 then
            R[A] = fn(R[A + 1], R[A + 2], R[A + 3], R[A + 4])
          else
            local argc = (B == -1) and (top - A) or B
            R[A] = fn(${v.tunpack}(R, A + 1, A + argc))
          end
          top = A
        elseif C == 0 then
          if B == 0 then
            fn()
          elseif B == 1 then
            fn(R[A + 1])
          elseif B == 2 then
            fn(R[A + 1], R[A + 2])
          elseif B == 3 then
            fn(R[A + 1], R[A + 2], R[A + 3])
          elseif B == 4 then
            fn(R[A + 1], R[A + 2], R[A + 3], R[A + 4])
          else
            local argc = (B == -1) and (top - A) or B
            fn(${v.tunpack}(R, A + 1, A + argc))
          end
        else
          local argc = (B == -1) and (top - A) or B
          local res = ${v.tpack}(fn(${v.tunpack}(R, A + 1, A + argc)))
          if C == -1 then
            for i = 1, res.n do R[A + i - 1] = res[i] end
            top = A + res.n - 1
          else
            for i = 1, C do R[A + i - 1] = res[i] end
            top = A + C - 1
          end
        end
      `,
    },
    {
      code: op.RETURN,
      body: `
        if B == 0 then
          if ${v.tclear} then ${v.tclear}(R); proto._p = R end
          return
        elseif B == 1 then
          local rv = R[A]
          if ${v.tclear} then ${v.tclear}(R); proto._p = R end
          return rv
        end
        local cnt = (B == -1) and (top - A + 1) or B
        if cnt <= 0 then
          if ${v.tclear} then ${v.tclear}(R); proto._p = R end
          return
        end
        return ${v.tunpack}(R, A, A + cnt - 1)
      `,
    },
    {
      code: op.CLOSURE,
      body: `
        local subProto = protos[B]
        local uvDesc = subProto.uv
        local uvLen = #uvDesc
        if uvLen == 0 then
          R[A] = ${v.wrapProto}(subProto, nil)
        else
          local childUpvals = ${v.tcreate}(uvLen)
          for i = 1, uvLen do
            local desc = uvDesc[i]
            if desc[1] == 1 then
              childUpvals[i] = R[desc[2]]
            else
              childUpvals[i] = upvals[desc[2]]
            end
          end
          R[A] = ${v.wrapProto}(subProto, childUpvals)
        end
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
          local mt = getmetatable(R[A])
          if type(mt) == "table" and mt.__iter then
            R[A], R[A + 1], R[A + 2] = mt.__iter(R[A])
          else
            R[A + 1] = R[A]
            R[A] = next
            R[A + 2] = nil
          end
        end
        pc = B
      `,
    },
    {
      code: op.FORGLOOP,
      body: `
        if C == 2 then
          local k, val = R[A](R[A + 1], R[A + 2])
          if k ~= nil then
            R[A + 2] = k
            R[A + 3] = k
            R[A + 4] = val
            pc = B
          end
        elseif C == 1 then
          local k = R[A](R[A + 1], R[A + 2])
          if k ~= nil then
            R[A + 2] = k
            R[A + 3] = k
            pc = B
          end
        else
          local res = ${v.tpack}(R[A](R[A + 1], R[A + 2]))
          if res[1] ~= nil then
            R[A + 2] = res[1]
            for i = 1, C do R[A + 2 + i] = res[i] end
            pc = B
          end
        end
      `,
    },
  ];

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

  const PAYLOAD_TOKEN = '__LUAUSHIELD_PAYLOAD_TOKEN__';
  const ALPHA_TOKEN = '__LUAUSHIELD_ALPHA_TOKEN__';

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

  local ${v.payload} = "${PAYLOAD_TOKEN}"
  local ${v.b64Alpha} = "${ALPHA_TOKEN}"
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
          K[i] = ${v.tconcat}(parts)
        end
      end
    end

    local codeCount = ${v.readVarUint}()
    local cOp = ${v.tcreate}(codeCount)
    local cA = ${v.tcreate}(codeCount)
    local cB = ${v.tcreate}(codeCount)
    local cC = ${v.tcreate}(codeCount)
    for i = 1, codeCount do
      cOp[i] = ${v.bxor}(${v.readByte}(), ${v.dispMask})
      cA[i] = ${v.readVarInt}()
      cB[i] = ${v.readVarInt}()
      cC[i] = ${v.readVarInt}()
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
      cOp = cOp,
      cA = cA,
      cB = cB,
      cC = cC,
      uv = uv,
      protos = protos,
    }
  end

  local function ${v.wrapProto}(proto, upvals)
    local K = proto.K
    local cOp = proto.cOp
    local cA = proto.cA
    local cB = proto.cB
    local cC = proto.cC
    local protos = proto.protos
    local numParams = proto.numParams
    local isVararg = proto.isVararg
    local maxReg = proto.maxReg

    return function(...)
      local R = proto._p
      if R then
        proto._p = nil
      else
        R = ${v.tcreate}(maxReg + 16)
      end

      local varargs
      local varargCount = 0
      if not isVararg then
        if numParams == 1 then
          R[1] = ...
        elseif numParams == 2 then
          R[1], R[2] = ...
        elseif numParams == 3 then
          R[1], R[2], R[3] = ...
        elseif numParams == 4 then
          R[1], R[2], R[3], R[4] = ...
        elseif numParams > 4 then
          local args = ${v.tpack}(...)
          for i = 1, numParams do R[i] = args[i] end
        end
      else
        local args = ${v.tpack}(...)
        for i = 1, numParams do R[i] = args[i] end
        varargCount = args.n - numParams
        if varargCount < 0 then varargCount = 0 end
        varargs = ${v.tcreate}(varargCount)
        for i = 1, varargCount do
          varargs[i] = args[numParams + i]
        end
      end

      local pc = 1
      local top = maxReg
      while true do
        local opcode = cOp[pc]
        local A = cA[pc]
        local B = cB[pc]
        local C = cC[pc]
        pc = pc + 1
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

  // Inject Base64 payload & alphabet AFTER minification so regex never corrupts them
  return output
    .replace(PAYLOAD_TOKEN, () => encryptedB64)
    .replace(ALPHA_TOKEN, () => 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/');
}
