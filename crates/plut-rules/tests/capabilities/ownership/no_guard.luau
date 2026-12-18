-- rule: GB118
-- expect: 1
Remote.OnServerEvent:Connect(function(player, id)
	local item = ServerStorage.Items[id]
	item:Destroy()
end)
