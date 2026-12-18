-- rule: GB110
-- expect: 1
Remote.OnServerEvent:Connect(function(player, amount)
	local store = DataStore
	store:SetAsync("key", amount)
end)
