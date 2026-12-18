-- rule: GB110
-- expect: 0
Remote.OnServerEvent:Connect(function(player, amount)
	DataStore:SetAsync("key", 1 + 1)
end)
