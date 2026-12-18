-- rule: GB110
-- expect: 1
Remote.OnServerEvent:Connect(function(player, amount)
	local profile = { Coins = 0 }
	profile.Coins = amount
	DataStore:SetAsync("key", profile)
end)
