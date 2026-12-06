local ReplicatedStorage = game:GetService("ReplicatedStorage")

local remotes = ReplicatedStorage.Remotes

local prices = {
	sword = 100,
	shield = 250,
}

-- Vulnerable: the client chooses both the item and the price.
remotes.BuyItem.OnServerEvent:Connect(function(player, itemId, price)
	player.leaderstats.Coins.Value -= price
	player.Inventory[itemId] = true
end)

-- Safe: the server looks up the price and checks the balance.
remotes.BuyItemSafe.OnServerEvent:Connect(function(player, itemId)
	local price = prices[itemId]
	if not price or player.leaderstats.Coins.Value < price then
		return
	end

	player.leaderstats.Coins.Value -= price
	player.Inventory[itemId] = true
end)
