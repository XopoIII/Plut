-- rule: GB110
-- expect: 1
-- project: true
Remote.OnServerEvent:Connect(function(player, amount)
	local function save()
		DataStore:SetAsync("key", amount)
	end
	save()
end)
