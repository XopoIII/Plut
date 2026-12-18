-- rule: GB110
-- expect: 1
Remote.OnServerEvent:Connect(function(player, amount)
	local value = 0
	for _ = 1, 3 do
		value = amount
	end
	DataStore:SetAsync("key", value)
end)
