-- rule: GB110
-- expect: 0
Remote.OnServerEvent:Connect(function(player, amount)
	local profile = { Coins = 0 }
	profile.Coins = 10
	DataStore:SetAsync("key", profile)
end)
