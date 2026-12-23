-- rule: GB110
-- expect: 1
-- project: true
Remote.OnServerEvent:Connect(function(player, amount)
	local bucket = {}
	bucket[player] = amount
	DataStore:SetAsync("key", bucket[player])
end)
