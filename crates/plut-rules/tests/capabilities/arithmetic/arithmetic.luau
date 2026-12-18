-- rule: GB110
-- expect: 1
Remote.OnServerEvent:Connect(function(player, amount)
	DataStore:SetAsync("key", amount + 1)
end)
