const MAX_FILE_BYTES = 512 * 1024;

const SAMPLES = {
  players: `-- Basic Roblox LocalPlayer Info
local Players = game:GetService("Players")
local player = Players.LocalPlayer

local function GetInfo()
	local name = player.Name
	local id = player.UserId

	print("Welcome, " .. name)
	print("UserId:", id)
end

local enabled = true

if enabled then
	GetInfo()
end
`,
  remote: `-- Roblox RemoteEvent + Luau Type Annotations + :: Type Cast
local ReplicatedStorage = game:GetService("ReplicatedStorage")
local Players = game:GetService("Players")

type DamagePayload = {
	targetName: string,
	amount: number,
}

local combatRemote = ReplicatedStorage:WaitForChild("CombatEvent") :: RemoteEvent

@native
local function sendDamage(target: Player, baseDamage: number, multiplier: number?): boolean
	local mult = multiplier or 1
	local finalDamage = math.clamp(baseDamage * mult, 1, 500)
	local payload: DamagePayload = {
		targetName = target.Name,
		amount = finalDamage,
	}
	combatRemote:FireServer("DealDamage", payload)
	return true
end

local localPlayer = Players.LocalPlayer
if localPlayer then
	sendDamage(localPlayer, 25, 1.5)
end
`,
  inventory: `-- Generalized Iteration + Compound Operators + If Expression + continue
local inventory = {
	Sword = 1,
	Potion = 5,
	BrokenShield = 0,
	Arrow = 42,
}

local totalItems = 0
local summary = "Items: "

for itemName, count in inventory do
	if count <= 0 then
		continue
	end
	totalItems += count
	local tag = if count > 10 then "(Bulk)" else "(Normal)"
	summary ..= itemName .. "=" .. tostring(count) .. tag .. "; "
end

print(summary, "Total:", totalItems)
`,
  interp: `-- String Interpolation + task.spawn + ModuleScript OOP
local StatsModule = {}
StatsModule.__index = StatsModule

function StatsModule.new(playerName: string, maxHp: number)
	local self = setmetatable({}, StatsModule)
	self.Name = playerName
	self.HP = maxHp
	self.MaxHP = maxHp
	return self
end

function StatsModule:TakeDamage(dmg: number)
	self.HP -= dmg
	if self.HP < 0 then
		self.HP = 0
	end
	local status = \`Player {self.Name} now has {self.HP}/{self.MaxHP} HP!\`
	task.spawn(function()
		print(status)
	end)
end

return StatsModule
`,
};

const fileInput = document.getElementById('fileInput');
const dropZone = document.getElementById('dropZone');
const inputCode = document.getElementById('inputCode');
const outputCode = document.getElementById('outputCode');
const obfBtn = document.getElementById('obfBtn');
const downloadBtn = document.getElementById('downloadBtn');
const copyBtn = document.getElementById('copyBtn');
const exampleSelect = document.getElementById('exampleSelect');
const alertBox = document.getElementById('alertBox');
const fileBadge = document.getElementById('fileBadge');
const statsBadge = document.getElementById('statsBadge');

let currentFilename = 'script.luau';

function showAlert(type, message) {
  alertBox.className = `alert ${type}`;
  alertBox.textContent = message;
}

function clearAlert() {
  alertBox.className = 'alert hidden';
  alertBox.textContent = '';
}

function loadFile(file) {
  clearAlert();
  if (!file) return;

  const validExt = /\.(lua|luau|txt)$/i.test(file.name);
  if (!validExt) {
    showAlert('error', 'Unsupported file type. Please upload a .lua or .luau file.');
    return;
  }

  if (file.size > MAX_FILE_BYTES) {
    showAlert('error', `File is too large (${Math.round(file.size / 1024)} KB). Maximum is 512 KB.`);
    return;
  }

  const reader = new FileReader();
  reader.onload = () => {
    inputCode.value = String(reader.result || '');
    currentFilename = file.name;
    fileBadge.textContent = `${file.name} (${(file.size / 1024).toFixed(1)} KB)`;
  };
  reader.onerror = () => {
    showAlert('error', 'Failed to read the selected file.');
  };
  reader.readAsText(file);
}

fileInput.addEventListener('change', (e) => {
  loadFile(e.target.files?.[0]);
  fileInput.value = '';
});

['dragenter', 'dragover'].forEach((evt) => {
  dropZone.addEventListener(evt, (e) => {
    e.preventDefault();
    dropZone.classList.add('drag-over');
  });
});

['dragleave', 'drop'].forEach((evt) => {
  dropZone.addEventListener(evt, (e) => {
    e.preventDefault();
    dropZone.classList.remove('drag-over');
  });
});

dropZone.addEventListener('drop', (e) => {
  const file = e.dataTransfer?.files?.[0];
  loadFile(file);
});

exampleSelect.addEventListener('change', () => {
  const key = exampleSelect.value;
  if (key && SAMPLES[key]) {
    clearAlert();
    inputCode.value = SAMPLES[key];
    currentFilename = `${key}.luau`;
    fileBadge.textContent = `Sample: ${currentFilename}`;
  }
});

obfBtn.addEventListener('click', async () => {
  clearAlert();
  const code = inputCode.value;
  if (!code.trim()) {
    showAlert('error', 'Please upload a .lua/.luau file or paste Luau code first.');
    return;
  }

  const options = {
    renameLocals: document.getElementById('optRename').checked,
    encodeStrings: document.getElementById('optStrings').checked,
    encodeNumbers: document.getElementById('optNumbers').checked,
    controlFlowFlattening: document.getElementById('optCff').checked,
    opaquePredicates: document.getElementById('optOpaque').checked,
    minify: document.getElementById('optMinify').checked,
  };

  obfBtn.disabled = true;
  obfBtn.textContent = 'Obfuscating...';
  statsBadge.textContent = 'Processing AST...';

  try {
    const res = await fetch('/api/obfuscate', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ code, options }),
    });

    const data = await res.json();
    if (!res.ok || !data.ok) {
      outputCode.value = '';
      downloadBtn.disabled = true;
      copyBtn.disabled = true;
      statsBadge.textContent = 'Error';
      showAlert('error', data.error || 'Obfuscation failed.');
      return;
    }

    outputCode.value = data.code;
    downloadBtn.disabled = false;
    copyBtn.disabled = false;

    const s = data.stats;
    statsBadge.textContent =
      `${(s.outputBytes / 1024).toFixed(1)} KB • ${s.renamedLocals} locals • ${s.uniqueStrings} strings • ${s.flattenedBlocks} CFF • ${s.elapsedMs}ms`;
    showAlert('success', `Obfuscation complete in ${s.elapsedMs}ms.`);
  } catch (_err) {
    statsBadge.textContent = 'Network Error';
    showAlert('error', 'Unable to reach the obfuscator server.');
  } finally {
    obfBtn.disabled = false;
    obfBtn.textContent = 'Obf';
  }
});

downloadBtn.addEventListener('click', () => {
  const code = outputCode.value;
  if (!code) return;

  const extMatch = currentFilename.match(/\.(luau|lua)$/i);
  const ext = extMatch ? extMatch[0] : '.luau';
  const base = currentFilename.replace(/\.(luau|lua|txt)$/i, '');
  const outName = `${base}.obf${ext}`;

  const blob = new Blob([code], { type: 'text/plain;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = outName;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
});

copyBtn.addEventListener('click', async () => {
  if (!outputCode.value) return;
  try {
    await navigator.clipboard.writeText(outputCode.value);
    const prev = copyBtn.textContent;
    copyBtn.textContent = 'Copied!';
    setTimeout(() => {
      copyBtn.textContent = prev;
    }, 1500);
  } catch {
    outputCode.select();
    document.execCommand('copy');
  }
});
