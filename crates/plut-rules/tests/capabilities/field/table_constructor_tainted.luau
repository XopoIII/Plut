-- rule: GB110
-- expect: 1
-- project: true
Remote.OnServerEvent:Connect(function(player, amount)
	local data = { coins = amount, name = "safe" }
	DataStore:SetAsync("key", data.coins)
end)
