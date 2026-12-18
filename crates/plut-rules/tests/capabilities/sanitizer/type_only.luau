-- rule: GB110
-- expect: 1
Remote.OnServerEvent:Connect(function(player, amount)
	if typeof(amount) ~= "number" then return end
	DataStore:SetAsync("key", amount)
end)
