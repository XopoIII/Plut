-- rule: GB110
-- expect: 1
Remote.OnServerEvent:Connect(function(player, amount, flag)
	local value = 0
	if flag then
		value = amount
	end
	DataStore:SetAsync("key", value)
end)
