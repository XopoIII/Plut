-- rule: GB118
-- expect: 0
Remote.OnServerEvent:Connect(function(player, id)
	local item = ServerStorage.Items[id]
	if item.Owner.Value ~= player then return end
	item:Destroy()
end)
