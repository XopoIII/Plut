-- rule: GB110
-- expect: 1
Remote.OnServerEvent:Connect(function(player, amount)
	local value = amount
	DataStore:SetAsync("key", value)
end)
