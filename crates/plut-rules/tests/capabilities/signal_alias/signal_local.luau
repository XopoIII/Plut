-- rule: GB101
-- expect: 1
local signal = Remote.OnServerEvent
signal:Connect(function(player, price)
	player.leaderstats.Coins.Value -= price
end)
