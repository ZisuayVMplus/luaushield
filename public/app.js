const MAX_FILE_BYTES = 512 * 1024;
const THEME_STORAGE_KEY = 'janangkan-theme';
const API_KEY_STORAGE_KEY = 'janangkan-api-key';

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
const obfBtnLabel = obfBtn.querySelector('.btn-label') || obfBtn;
const downloadBtn = document.getElementById('downloadBtn');
const copyBtn = document.getElementById('copyBtn');
const clearBtn = document.getElementById('clearBtn');
const exampleSelect = document.getElementById('exampleSelect');
const alertBox = document.getElementById('alertBox');
const fileBadge = document.getElementById('fileBadge');
const statsBadge = document.getElementById('statsBadge');
const themeToggle = document.getElementById('themeToggle');

const openApiKeyBtn = document.getElementById('openApiKeyBtn');
const apiModal = document.getElementById('apiModal');
const closeApiModal = document.getElementById('closeApiModal');
const apiKeyInput = document.getElementById('apiKeyInput');
const apiKeyMeta = document.getElementById('apiKeyMeta');
const copyApiKeyBtn = document.getElementById('copyApiKeyBtn');
const regenApiKeyBtn = document.getElementById('regenApiKeyBtn');
const codeTabs = document.getElementById('codeTabs');
const copySnippetBtn = document.getElementById('copySnippetBtn');
const apiCodeSnippet = document.getElementById('apiCodeSnippet');

let currentFilename = 'script.luau';
let currentApiKey = '';
let activeSnippetLang = 'curl';

function showAlert(type, message) {
  alertBox.className = `alert ${type}`;
  alertBox.textContent = message;
}

function clearAlert() {
  alertBox.className = 'alert hidden';
  alertBox.textContent = '';
}

function formatBytes(bytes) {
  if (!Number.isFinite(bytes)) return '0 B';
  if (bytes < 1024) return `${bytes} B`;
  return `${(bytes / 1024).toFixed(1)} KB`;
}

async function copyText(text, btnEl, doneLabel = 'Copied') {
  if (!text) return;
  try {
    await navigator.clipboard.writeText(text);
  } catch {
    const tmp = document.createElement('textarea');
    tmp.value = text;
    tmp.style.position = 'fixed';
    tmp.style.opacity = '0';
    document.body.appendChild(tmp);
    tmp.select();
    document.execCommand('copy');
    tmp.remove();
  }
  const prev = btnEl.textContent;
  btnEl.textContent = doneLabel;
  setTimeout(() => {
    btnEl.textContent = prev;
  }, 1400);
}

// Theme toggle (Light / Dark)
themeToggle.addEventListener('click', () => {
  const current = document.documentElement.dataset.theme === 'dark' ? 'dark' : 'light';
  const next = current === 'dark' ? 'light' : 'dark';
  document.documentElement.dataset.theme = next;
  try {
    localStorage.setItem(THEME_STORAGE_KEY, next);
  } catch {}
});

// File upload & drag-and-drop
function loadFile(file) {
  clearAlert();
  if (!file) return;

  if (!/\.(lua|luau|txt)$/i.test(file.name)) {
    showAlert('error', 'Unsupported file type. Upload a .lua, .luau, or .txt file.');
    return;
  }

  if (file.size > MAX_FILE_BYTES) {
    showAlert('error', `File is too large (${formatBytes(file.size)}). Maximum allowed is 512 KB.`);
    return;
  }

  const reader = new FileReader();
  reader.onload = () => {
    inputCode.value = String(reader.result || '');
    currentFilename = file.name;
    fileBadge.textContent = `${file.name} (${formatBytes(file.size)})`;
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
  loadFile(e.dataTransfer?.files?.[0]);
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

clearBtn.addEventListener('click', () => {
  clearAlert();
  inputCode.value = '';
  outputCode.value = '';
  exampleSelect.value = '';
  currentFilename = 'script.luau';
  fileBadge.textContent = 'Drop .lua / .luau or paste source';
  statsBadge.textContent = 'Idle';
  downloadBtn.disabled = true;
  copyBtn.disabled = true;
  inputCode.focus();
});

// Obfuscate action (full protection enforced server-side)
async function runObfuscate() {
  clearAlert();
  const code = inputCode.value;
  if (!code.trim()) {
    showAlert('error', 'Upload a .lua/.luau file or paste Luau code first.');
    return;
  }

  obfBtn.disabled = true;
  obfBtnLabel.textContent = 'Building...';
  statsBadge.textContent = 'Compiling VM...';

  try {
    const res = await fetch('/api/obfuscate', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ code }),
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

    const s = data.stats || {};
    const parts = [formatBytes(s.outputBytes)];
    if (typeof s.functions === 'number') parts.push(`${s.functions} fn`);
    if (typeof s.instructions === 'number') parts.push(`${s.instructions} ops`);
    if (typeof s.constants === 'number') parts.push(`${s.constants} consts`);
    if (typeof s.elapsedMs === 'number') parts.push(`${s.elapsedMs}ms`);

    statsBadge.textContent = parts.join(' • ');
    showAlert('success', `Protected in ${s.elapsedMs ?? 0}ms (${formatBytes(s.outputBytes)}).`);
  } catch {
    statsBadge.textContent = 'Offline';
    showAlert('error', 'Unable to reach the Janangkan server.');
  } finally {
    obfBtn.disabled = false;
    obfBtnLabel.textContent = 'Obfuscate';
  }
}

obfBtn.addEventListener('click', runObfuscate);

inputCode.addEventListener('keydown', (e) => {
  if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') {
    e.preventDefault();
    if (!obfBtn.disabled) runObfuscate();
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

copyBtn.addEventListener('click', () => {
  copyText(outputCode.value, copyBtn, 'Copied');
});

// External API Key Modal & Code Snippets
function buildSnippet(lang, key) {
  const origin = window.location.origin;
  const endpoint = `${origin}/v1/obfuscate`;
  const displayKey = key || 'YOUR_API_KEY';

  if (lang === 'curl') {
    return `curl -X POST "${endpoint}?raw=1" \\
  -H "X-API-Key: ${displayKey}" \\
  -H "Content-Type: text/plain" \\
  --data-binary @script.luau -o script.obf.luau`;
  }

  if (lang === 'js') {
    return `const res = await fetch("${endpoint}", {
  method: "POST",
  headers: {
    "Content-Type": "application/json",
    "X-API-Key": "${displayKey}"
  },
  body: JSON.stringify({ code: 'print("Hello from Janangkan")' })
});

const data = await res.json();
if (!data.ok) throw new Error(data.error);
console.log(data.code);`;
  }

  if (lang === 'python') {
    return `import requests

res = requests.post(
    "${endpoint}",
    headers={"X-API-Key": "${displayKey}"},
    json={"code": 'print("Hello from Janangkan")'},
    timeout=30,
)
data = res.json()
print(data["code"])`;
  }

  return `local HttpService = game:GetService("HttpService")

local response = HttpService:RequestAsync({
	Url = "${endpoint}?raw=1",
	Method = "POST",
	Headers = {
		["Content-Type"] = "text/plain",
		["X-API-Key"] = "${displayKey}",
	},
	Body = 'print("Hello from Janangkan")',
})

if response.Success then
	print(response.Body)
end`;
}

function renderSnippet() {
  apiCodeSnippet.textContent = buildSnippet(activeSnippetLang, currentApiKey);
}

function setApiKeyDisplay(key) {
  currentApiKey = key;
  apiKeyInput.value = key;
  copyApiKeyBtn.disabled = !key;
  renderSnippet();
}

async function fetchNewApiKey() {
  regenApiKeyBtn.disabled = true;
  copyApiKeyBtn.disabled = true;
  apiKeyInput.value = 'Generating key...';

  try {
    const res = await fetch('/api/keys', { method: 'POST' });
    const data = await res.json();
    if (!res.ok || !data.ok || !data.apiKey) {
      apiKeyInput.value = data.error || 'Failed to generate API key.';
      return;
    }

    try {
      localStorage.setItem(API_KEY_STORAGE_KEY, data.apiKey);
    } catch {}

    if (data.rateLimit && data.maxSizeKB) {
      apiKeyMeta.textContent = `${data.rateLimit} • Max ${data.maxSizeKB} KB`;
    }
    setApiKeyDisplay(data.apiKey);
  } catch {
    apiKeyInput.value = 'Network error while generating key.';
  } finally {
    regenApiKeyBtn.disabled = false;
  }
}

async function ensureApiKey() {
  let saved = '';
  try {
    saved = localStorage.getItem(API_KEY_STORAGE_KEY) || '';
  } catch {}

  if (saved) {
    apiKeyInput.value = 'Verifying saved key...';
    try {
      const res = await fetch('/api/keys/verify', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ apiKey: saved }),
      });
      const data = await res.json();
      if (res.ok && data.ok && data.valid) {
        setApiKeyDisplay(saved);
        return;
      }
    } catch {}
  }

  await fetchNewApiKey();
}

function openModal() {
  apiModal.classList.remove('hidden');
  renderSnippet();
  ensureApiKey();
}

function closeModal() {
  apiModal.classList.add('hidden');
}

openApiKeyBtn.addEventListener('click', openModal);
closeApiModal.addEventListener('click', closeModal);

apiModal.addEventListener('click', (e) => {
  if (e.target === apiModal) closeModal();
});

document.addEventListener('keydown', (e) => {
  if (e.key === 'Escape' && !apiModal.classList.contains('hidden')) {
    closeModal();
  }
});

copyApiKeyBtn.addEventListener('click', () => {
  copyText(currentApiKey, copyApiKeyBtn, 'Copied');
});

regenApiKeyBtn.addEventListener('click', () => {
  fetchNewApiKey();
});

codeTabs.addEventListener('click', (e) => {
  const btn = e.target.closest('.tab');
  if (!btn) return;
  const lang = btn.dataset.lang;
  if (!lang) return;

  activeSnippetLang = lang;
  codeTabs.querySelectorAll('.tab').forEach((t) => {
    const isActive = t === btn;
    t.classList.toggle('active', isActive);
    t.setAttribute('aria-selected', String(isActive));
  });
  renderSnippet();
});

copySnippetBtn.addEventListener('click', () => {
  copyText(apiCodeSnippet.textContent, copySnippetBtn, 'Copied');
});
