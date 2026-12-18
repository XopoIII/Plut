-- rule: GB110
-- expect: 0
Remote.OnServerEvent:Connect(function(player, amount)
	local value = 10
	DataStore:SetAsync("key", value)
end)
