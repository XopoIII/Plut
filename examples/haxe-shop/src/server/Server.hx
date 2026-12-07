package server;

class Server
{
	@:topLevelCall
	static function main()
	{
		var remote = new rblx.instances.RemoteEvent();
		remote.name = "ShopRemote";
		remote.parent = Services.replicatedStorage;

		// The extern types OnServerEvent as (player, Rest<Dynamic>), and the Lua
		// target names a rest parameter "..." while still reading it by name.
		// Casting to a fixed arity keeps the generated Lua readable.
		(cast remote.onServerEvent : rblx.RBXScriptSignal<(player:rblx.instances.Player, itemId:String, price:Int) -> Void>).connect(function(player, itemId, price)
		{
			var leaderstats = cast(player.findFirstChild("leaderstats"), rblx.instances.Folder);
			var coins = cast(leaderstats.findFirstChild("Coins"), rblx.instances.IntValue);
			coins.value -= price;

			var inventory = cast(player.findFirstChild("Inventory"), rblx.instances.Folder);
			inventory.setAttribute(itemId, true);
		});
	}
}
