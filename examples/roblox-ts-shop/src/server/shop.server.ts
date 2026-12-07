import { ReplicatedStorage } from "@rbxts/services";

const remotes = ReplicatedStorage.WaitForChild("Remotes") as Folder;
const buyItem = remotes.WaitForChild("BuyItem") as RemoteEvent;
const buyItemSafe = remotes.WaitForChild("BuyItemSafe") as RemoteEvent;

const prices: { [itemId: string]: number } = {
	sword: 100,
	shield: 250,
};

// Vulnerable: the client chooses both the item and the price.
buyItem.OnServerEvent.Connect((player: Player, itemId, price) => {
	const id = itemId as string;
	const cost = price as number;
	const leaderstats = player.FindFirstChild("leaderstats") as Folder;
	const coins = leaderstats.FindFirstChild("Coins") as IntValue;
	coins.Value -= cost;

	const inventory = player.FindFirstChild("Inventory") as Folder;
	inventory.SetAttribute(id, true);
});

// Safe: the server looks up the price and checks the balance.
buyItemSafe.OnServerEvent.Connect((player: Player, itemId) => {
	const id = itemId as string;
	const price = prices[id];
	if (price === undefined) return;
	const leaderstats = player.FindFirstChild("leaderstats") as Folder;
	const coins = leaderstats.FindFirstChild("Coins") as IntValue;
	if (coins.Value < price) return;
	coins.Value -= price;
});
