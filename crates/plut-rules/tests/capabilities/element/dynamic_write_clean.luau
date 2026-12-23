-- rule: GB110
-- expect: 0
-- project: true
Remote.OnServerEvent:Connect(function(player, amount)
	local bucket = {}
	bucket[player] = 10
	DataStore:SetAsync("key", bucket[player])
end)
