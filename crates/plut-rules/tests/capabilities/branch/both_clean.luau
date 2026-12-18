-- rule: GB110
-- expect: 0
Remote.OnServerEvent:Connect(function(player, amount, flag)
	local value = 0
	if flag then
		value = 10
	else
		value = 20
	end
	DataStore:SetAsync("key", value)
end)
