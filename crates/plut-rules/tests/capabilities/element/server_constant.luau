-- rule: GB118
-- expect: 0
Remote.OnServerEvent:Connect(function(player, id)
	local item = ServerStorage.Items:FindFirstChild("Sword")
	item:Destroy()
end)
