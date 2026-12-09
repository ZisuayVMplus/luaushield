import crypto from 'node:crypto';

export const OP_NAMES = [
  'LOADK',       // R[A] = K[B]
  'LOADNIL',     // R[A..A+B-1] = nil
  'LOADBOOL',    // R[A] = (B ~= 0); if C ~= 0 then pc += 1
  'MOVE',        // R[A] = R[B]
  'NEWBOX',      // R[A] = { R[B] } (for captured upvalues)
  'GETBOX',      // R[A] = R[B][1]
  'SETBOX',      // R[B][1] = R[A]
  'GETUPVAL',    // R[A] = upvals[B][1]
  'SETUPVAL',    // upvals[B][1] = R[A]
  'GETGLOBAL',   // R[A] = env[K[B]]
  'SETGLOBAL',   // env[K[B]] = R[A]
  'NEWTABLE',    // R[A] = {}
  'GETTABLE',    // R[A] = R[B][R[C]]
  'SETTABLE',    // R[A][R[B]] = R[C]
  'GETFIELD',    // R[A] = R[B][K[C]]
  'SETFIELD',    // R[A][K[B]] = R[C]
  'SETLIST',     // R[A][C + i - 1] = R[A + i] (B = count or -1 for MULTIRES)
  'SELF',        // R[A+1] = R[B]; R[A] = R[B][K[C]]
  'ADD',         // R[A] = R[B] + R[C]
  'SUB',         // R[A] = R[B] - R[C]
  'MUL',         // R[A] = R[B] * R[C]
  'DIV',         // R[A] = R[B] / R[C]
  'IDIV',        // R[A] = math.floor(R[B] / R[C])
  'MOD',         // R[A] = R[B] % R[C]
  'POW',         // R[A] = R[B] ^ R[C]
  'CONCAT',      // R[A] = R[B] .. R[C]
  'UNM',         // R[A] = -R[B]
  'NOT',         // R[A] = not R[B]
  'LEN',         // R[A] = #R[B]
  'TOSTR',       // R[A] = tostring(R[B])
  'EQ',          // R[A] = (R[B] == R[C])
  'NEQ',         // R[A] = (R[B] ~= R[C])
  'LT',          // R[A] = (R[B] < R[C])
  'LE',          // R[A] = (R[B] <= R[C])
  'JMP',         // pc = B
  'JMPF',        // if not R[A] then pc = B
  'JMPT',        // if R[A] then pc = B
  'CALL',        // R[A].. = R[A](R[A+1]..R[A+B])
  'RETURN',      // return R[A]..R[A+B-1]
  'CLOSURE',     // R[A] = closure(protos[B], upvals)
  'VARARG',      // R[A].. = ...
  'FORPREP',     // numeric for init & jump to condition
  'FORLOOP',     // numeric for step & branch
  'FORGPREP',    // generalized/table iterator prep
  'FORGLOOP',    // generic for step & branch
];

function shuffleArray(arr) {
  const copy = [...arr];
  for (let i = copy.length - 1; i > 0; i--) {
    const j = crypto.randomInt(0, i + 1);
    [copy[i], copy[j]] = [copy[j], copy[i]];
  }
  return copy;
}

export function createBuildLayout() {
  const ids = shuffleArray(OP_NAMES.map((_, idx) => idx));
  const opMap = {};
  const reverseMap = {};

  OP_NAMES.forEach((name, idx) => {
    opMap[name] = ids[idx];
    reverseMap[ids[idx]] = name;
  });

  // Per-build random cipher keys
  const xorKey = crypto.randomInt(17, 251);
  const seed = crypto.randomInt(100000, 0x7fffffff);
  const dispatchMask = crypto.randomInt(1, 255);

  return {
    opMap,
    reverseMap,
    xorKey,
    seed,
    dispatchMask,
  };
}
