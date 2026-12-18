-- rule: GB101
-- expect: 0
Remote.OnServerEvent:Connect(function(player, price)
	local cost = 10
	player.leaderstats.Coins.Value -= cost
end)
