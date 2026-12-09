import test from 'node:test';
import assert from 'node:assert/strict';
import { obfuscateLuau, parseLuau, LuauSyntaxError } from '../src/obfuscator/index.js';
import { encodeBytesWithCipher } from '../src/obfuscator/transformer.js';

// Independent JS mirror of our Luau runtime decoder to verify byte-exact decoding
function verifyDecodeMirror(encoded, alphabet, key, mult, salt) {
  if (encoded.length === 0) return [];
  const lookup = new Map();
  for (let i = 0; i < 64; i++) lookup.set(alphabet.charCodeAt(i), i);

  const bytes = [];
  for (let i = 0; i < encoded.length; i += 4) {
    const c0 = lookup.get(encoded.charCodeAt(i));
    const c1 = lookup.get(encoded.charCodeAt(i + 1));
    bytes.push(((c0 << 2) | (c1 >> 4)) & 0xff);
    if (i + 2 < encoded.length) {
      const c2 = lookup.get(encoded.charCodeAt(i + 2));
      bytes.push(((c1 << 4) | (c2 >> 2)) & 0xff);
      if (i + 3 < encoded.length) {
        const c3 = lookup.get(encoded.charCodeAt(i + 3));
        bytes.push(((c2 << 2) | c3) & 0xff);
      }
    }
  }

  return bytes.map((b, j0) => {
    const mask = (key[j0 % key.length] + ((j0 * mult + salt) % 256)) % 256;
    return (b ^ mask) & 0xff;
  });
}

test('Sample 1: RemoteEvent + Luau types + :: cast preserves Roblox APIs and re-parses cleanly', () => {
  const src = `
    local ReplicatedStorage = game:GetService("ReplicatedStorage")
    export type HitInfo = { target: string, dmg: number }
    local remote = ReplicatedStorage:WaitForChild("HitRemote") :: RemoteEvent

    local function reportHit(targetName: string, damage: number): boolean
      local info: HitInfo = { target = targetName, dmg = damage }
      remote:FireServer("Hit", info)
      return true
    end

    reportHit("Boss", 150)
  `;

  const { code, stats } = obfuscateLuau(src);

  // Must re-parse cleanly with zero syntax errors
  assert.doesNotThrow(() => parseLuau(code));

  // Roblox APIs, methods, properties, and table keys MUST remain intact
  assert.match(code, /game:GetService/);
  assert.match(code, /:WaitForChild/);
  assert.match(code, /:FireServer/);
  assert.match(code, /target=/);
  assert.match(code, /dmg=/);

  // Plain string literals should be encrypted, NOT present in plaintext
  assert.doesNotMatch(code, /"HitRemote"/);
  assert.doesNotMatch(code, /"Boss"/);

  // Local variable names should be renamed
  assert.doesNotMatch(code, /\breportHit\b/);
  assert.doesNotMatch(code, /\btargetName\b/);
  assert.ok(stats.renamedLocals >= 5);
  assert.ok(stats.uniqueStrings >= 4);
  assert.ok(stats.flattenedBlocks >= 1);
});

test('Sample 2: Table + generalized iteration + compound operators + continue + if-expression', () => {
  const src = `
    local bag = { Sword = 1, Potion = 5, Broken = 0 }
    local total = 0
    local log = ""

    for name, qty in bag do
      if qty <= 0 then
        continue
      end
      total += qty
      local label = if qty >= 5 then "Many" else "Few"
      log ..= name .. ":" .. label .. ","
    end

    local pos = Vector3.new(1, 2, 3)
    local cf = CFrame.new(pos.X, pos.Y, pos.Z)
    print(total, log, cf.Position)
  `;

  const { code } = obfuscateLuau(src);
  assert.doesNotThrow(() => parseLuau(code));

  // Preserve Roblox globals and properties
  assert.match(code, /Vector3\.new/);
  assert.match(code, /CFrame\.new/);
  assert.match(code, /\.Position/);
  assert.match(code, /\bcontinue\b/);
  assert.match(code, /\+=/);
  assert.match(code, /\.\.=/);
  assert.doesNotMatch(code, /"Many"/);
  assert.doesNotMatch(code, /"Few"/);
});

test('Sample 3: String interpolation + task.spawn + ModuleScript OOP preserves implicit self', () => {
  const src = `
    local Hero = {}
    Hero.__index = Hero

    function Hero.new(name: string, hp: number)
      local self = setmetatable({}, Hero)
      self.Name = name
      self.HP = hp
      return self
    end

    function Hero:TakeDamage(amount: number)
      self.HP -= amount
      local msg = \`Hero {self.Name} HP={self.HP} -- local function inside string\`
      task.spawn(function()
        print(msg)
      end)
    end

    return Hero
  `;

  const { code } = obfuscateLuau(src);
  assert.doesNotThrow(() => parseLuau(code));

  // Method definition & implicit `self` MUST survive intact
  assert.match(code, /:TakeDamage\(/);
  assert.match(code, /\bself\.HP/);
  assert.match(code, /\bself\.Name/);
  assert.match(code, /task\.spawn/);
  assert.match(code, /setmetatable/);

  // String content inside backticks must be encoded and never corrupt code
  assert.doesNotMatch(code, /local function inside string/);
});

test('Strings containing Lua keywords and comments are never corrupted by regex hacks', () => {
  const src = `
    local tricky = "local x = 1 -- not a comment; function foo() end"
    local longStr = [=[
      local fake = "inside long string"
      -- still inside string
    ]=]
    print(tricky, longStr)
  `;

  const { code } = obfuscateLuau(src);
  assert.doesNotThrow(() => parseLuau(code));
  assert.doesNotMatch(code, /inside long string/);
});

test('Syntax errors throw structured LuauSyntaxError with line and column', () => {
  const broken = `
    local x = 10
    if x == 10 then
      print("missing end")
  `;

  assert.throws(
    () => obfuscateLuau(broken),
    (err) => err instanceof LuauSyntaxError && typeof err.line === 'number' && typeof err.column === 'number'
  );
});

test('Shuffled-Base64 + Rolling XOR cipher round-trips ASCII, UTF-8 Thai, Emoji, and empty strings', () => {
  const alphabet = 'zyxwvutsrqponmlkjihgfedcbaZYXWVUTSRQPONMLKJIHGFEDCBA9876543210+/';
  const key = [13, 211, 77, 42, 199];
  const mult = 17;
  const salt = 93;
  const encoder = new TextEncoder();
  const decoder = new TextDecoder();

  const cases = ['', 'a', 'ab', 'abc', 'Hello Roblox!', 'ทดสอบภาษาไทย 🚀', 'local function() -- test'];
  for (const text of cases) {
    const origBytes = Array.from(encoder.encode(text));
    const encoded = encodeBytesWithCipher(origBytes, alphabet, key, mult, salt);
    const decodedBytes = verifyDecodeMirror(encoded, alphabet, key, mult, salt);
    assert.deepEqual(decodedBytes, origBytes);
    assert.equal(decoder.decode(new Uint8Array(decodedBytes)), text);
  }
});
