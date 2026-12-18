-- rule: GB110
-- expect: 0
Remote.OnServerEvent:Connect(function(player, amount)
	if amount ~= amount or math.abs(amount) == math.huge then return end
	DataStore:SetAsync("key", amount)
end)
