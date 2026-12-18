-- rule: GB110
-- expect: 0
Remote.OnServerEvent:Connect(function(player, amount)
	local store = DataStore
	store:SetAsync("key", 10)
end)
