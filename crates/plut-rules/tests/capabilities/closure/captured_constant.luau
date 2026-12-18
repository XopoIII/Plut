-- rule: GB110
-- expect: 0
Remote.OnServerEvent:Connect(function(player, amount)
	local function save()
		DataStore:SetAsync("key", 10)
	end
	save()
end)
