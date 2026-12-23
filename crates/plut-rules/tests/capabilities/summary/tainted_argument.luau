-- rule: GB118
-- expect: 1
-- project: true
local function pick(a, b) return b end
Remote.OnServerEvent:Connect(function(player, id)
	local item = ServerStorage.Items:FindFirstChild(id)
	local first = pick(item, "safe")
	local second = pick("safe", item)
	second:Destroy()
end)
