import crypto from 'node:crypto';

export const OP_NAMES = [
  'LOADK',
  'LOADNIL',
  'LOADBOOL',
  'MOVE',
  'NEWBOX',
  'GETBOX',
  'SETBOX',
  'GETUPVAL',
  'SETUPVAL',
  'GETGLOBAL',
  'SETGLOBAL',
  'NEWTABLE',
  'GETTABLE',
  'SETTABLE',
  'GETFIELD',
  'SETFIELD',
  'SETLIST',
  'SELF',
  'ADD',
  'SUB',
  'MUL',
  'DIV',
  'IDIV',
  'MOD',
  'POW',
  'CONCAT',
  'UNM',
  'NOT',
  'LEN',
  'TOSTR',
  'EQ',
  'NEQ',
  'LT',
  'LE',
  'JMP',
  'JMPF',
  'JMPT',
  'CALL',
  'RETURN',
  'CLOSURE',
  'VARARG',
  'FORPREP',
  'FORLOOP',
  'FORGPREP',
  'FORGLOOP',
];

const POLY_OPS = new Set([
  'LOADK',
  'MOVE',
  'GETGLOBAL',
  'GETFIELD',
  'SETFIELD',
  'SELF',
  'ADD',
  'SUB',
  'MUL',
  'JMP',
  'JMPF',
  'CALL',
  'RETURN',
]);

const DECOY_OP_COUNT = 14;
const STD_B64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
const PAD_CANDIDATES = '!#$%&*-.?@^_~';

function shuffleArray(arr) {
  const copy = [...arr];
  for (let i = copy.length - 1; i > 0; i--) {
    const j = crypto.randomInt(0, i + 1);
    [copy[i], copy[j]] = [copy[j], copy[i]];
  }
  return copy;
}

export function createBuildLayout() {
  // Build expanded list of opcode slots (real + polymorphic aliases + decoys)
  const slotDefs = [];
  for (const name of OP_NAMES) {
    slotDefs.push({ kind: 'real', name, variant: 0 });
    if (POLY_OPS.has(name)) {
      slotDefs.push({ kind: 'real', name, variant: 1 });
    }
  }
  for (let i = 0; i < DECOY_OP_COUNT; i++) {
    slotDefs.push({ kind: 'decoy', name: `DECOY_${i}`, variant: i });
  }

  const shuffledIds = shuffleArray(slotDefs.map((_, idx) => idx));
  const opMap = {};
  const opAliases = {};
  const decoyOps = [];
  const allSlots = [];

  slotDefs.forEach((def, idx) => {
    const id = shuffledIds[idx];
    allSlots.push({ id, ...def });
    if (def.kind === 'real') {
      if (!opAliases[def.name]) {
        opAliases[def.name] = [];
        opMap[def.name] = id;
      }
      opAliases[def.name].push(id);
    } else {
      decoyOps.push(id);
    }
  });

  function pickOp(name) {
    const list = opAliases[name];
    if (!list || list.length === 0) {
      throw new Error(`Unknown opcode: ${name}`);
    }
    return list.length === 1 ? list[0] : list[crypto.randomInt(0, list.length)];
  }

  // Custom shuffled Base64 alphabet & random pad char
  const b64Alphabet = shuffleArray(STD_B64.split('')).join('');
  const b64Pad = PAD_CANDIDATES[crypto.randomInt(0, PAD_CANDIDATES.length)];
  const alphaXorKey = crypto.randomInt(19, 241);

  // Randomized constant type tags (5 unique bytes)
  const tagPool = shuffleArray(Array.from({ length: 230 }, (_, i) => i + 15));
  const tags = {
    nil: tagPool[0],
    true: tagPool[1],
    false: tagPool[2],
    num: tagPool[3],
    str: tagPool[4],
  };

  // Shuffled binary layout order for proto header & sections
  const headerOrder = shuffleArray(['numParams', 'isVararg', 'maxReg']);
  const sectionOrder = shuffleArray(['consts', 'code', 'upvalues', 'protos']);

  // Shuffled numeric array slots for runtime proto struct (zero string keys)
  const slotNames = [
    'numParams',
    'isVararg',
    'maxReg',
    'K',
    'cOp',
    'cA',
    'cB',
    'cC',
    'uv',
    'protos',
    'pool',
  ];
  const slotIndices = shuffleArray(slotNames.map((_, i) => i + 1));
  const protoSlots = {};
  slotNames.forEach((n, i) => {
    protoSlots[n] = slotIndices[i];
  });

  // Safe exact-integer LCG parameters (state * mul < 2^53 in both JS and Luau)
  const sboxSeed = crypto.randomInt(100000, 0x7fffffff);
  const sboxMul = 4 * crypto.randomInt(25000, 240000) + 1;
  const sboxInc = 2 * crypto.randomInt(5000, 490000) + 1;

  const streamSeed = crypto.randomInt(100000, 0x7fffffff);
  const streamMul = 4 * crypto.randomInt(25000, 240000) + 1;
  const streamInc = 2 * crypto.randomInt(5000, 490000) + 1;

  return {
    opMap,
    opAliases,
    decoyOps,
    allSlots,
    pickOp,
    b64Alphabet,
    b64Pad,
    alphaXorKey,
    tags,
    headerOrder,
    sectionOrder,
    protoSlots,
    sboxSeed,
    sboxMul,
    sboxInc,
    streamSeed,
    streamMul,
    streamInc,
    xorKey: crypto.randomInt(17, 251),
    iv: crypto.randomInt(11, 245),
    stepMul: 2 * crypto.randomInt(3, 120) + 1,
    dispMask: crypto.randomInt(13, 249),
    storedDispMask: 0, // populated by serializer using bytecode checksum
    opStep: 2 * crypto.randomInt(3, 121) + 1,
    argStep: crypto.randomInt(5, 113),
    aOff: crypto.randomInt(-3000, 3000),
    bOff: crypto.randomInt(-3000, 3000),
    cOff: crypto.randomInt(-3000, 3000),
    strKey: crypto.randomInt(19, 239),
    strIdxStep: 2 * crypto.randomInt(3, 117) + 1,
    strPosStep: 2 * crypto.randomInt(3, 117) + 1,
  };
}
