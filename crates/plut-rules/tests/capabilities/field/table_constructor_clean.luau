-- rule: GB110
-- expect: 0
-- project: true
Remote.OnServerEvent:Connect(function(player, amount)
	local data = { coins = amount, name = "safe" }
	DataStore:SetAsync("key", data.name)
end)
