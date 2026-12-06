local ReplicatedStorage = game:GetService("ReplicatedStorage")

local remotes = ReplicatedStorage.Remotes

-- A normal client call. The server must not trust these arguments.
remotes.BuyItem:FireServer("sword", 1)
remotes.BuyItemSafe:FireServer("sword")
