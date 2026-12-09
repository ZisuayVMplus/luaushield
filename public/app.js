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
	Broken
