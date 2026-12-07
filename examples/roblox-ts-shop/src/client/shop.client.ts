import { ReplicatedStorage } from "@rbxts/services";

const remotes = ReplicatedStorage.WaitForChild("Remotes") as Folder;
const buyItem = remotes.WaitForChild("BuyItem") as RemoteEvent;
const buyItemSafe = remotes.WaitForChild("BuyItemSafe") as RemoteEvent;

buyItem.FireServer("sword", 100);
buyItemSafe.FireServer("sword");
