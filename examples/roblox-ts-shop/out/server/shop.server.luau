-- Compiled with roblox-ts v3.0.0
local TS = require(game:GetService("ReplicatedStorage"):WaitForChild("rbxts_include"):WaitForChild("RuntimeLib"))
local ReplicatedStorage = TS.import(script, game:GetService("ReplicatedStorage"), "node_modules", "@rbxts", "services").ReplicatedStorage
local remotes = ReplicatedStorage:WaitForChild("Remotes")
local buyItem = remotes:WaitForChild("BuyItem")
local buyItemSafe = remotes:WaitForChild("BuyItemSafe")
local prices = {
	sword = 100,
	shield = 250,
}
-- Vulnerable: the client chooses both the item and the price.
buyItem.OnServerEvent:Connect(function(player, itemId, price)
	local id = itemId
	local cost = price
	local leaderstats = player:FindFirstChild("leaderstats")
	local coins = leaderstats:FindFirstChild("Coins")
	coins.Value -= cost
	local inventory = player:FindFirstChild("Inventory")
	inventory:SetAttribute(id, true)
end)
-- Safe: the server looks up the price and checks the balance.
buyItemSafe.OnServerEvent:Connect(function(player, itemId)
	local id = itemId
	local price = prices[id]
	if price == nil then
		return nil
	end
	local leaderstats = player:FindFirstChild("leaderstats")
	local coins = leaderstats:FindFirstChild("Coins")
	if coins.Value < price then
		return nil
	end
	coins.Value -= price
end)
