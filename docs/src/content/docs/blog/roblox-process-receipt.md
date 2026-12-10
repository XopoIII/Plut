---
title: "ProcessReceipt must be idempotent: the purchase that grants twice"
date: 2026-12-10
excerpt: "Roblox can deliver the same receipt again. A handler that grants on every call gives the product away twice. Key the grant on the purchase id."
description: "Roblox can deliver the same receipt again. A handler that grants on every call gives the product away twice. Key the grant on the purchase id."
tags:
  - receipts
  - economy
authors:
  - xopoiii
---

A developer product is not a remote call. It is a receipt that Roblox delivers, and the same
receipt can arrive more than once, including after a crash or across servers. A handler that
grants on every call gives the product away twice.

```lua
MarketplaceService.ProcessReceipt = function(receipt)
	local player = Players:GetPlayerByUserId(receipt.PlayerId)
	player.leaderstats.Coins.Value += 100
	return Enum.ProductPurchaseDecision.PurchaseGranted
end
```

```text
warning[GB309] Purchases.server.luau:1:1
  this ProcessReceipt handler never checks the purchase id
```

[GB309](/Plut/rules/gb309/) is opt-in. It reports a direct handler that grants and never
names a purchase id. A file that names one anywhere is left alone, because a helper may own
the check.

## The key is the purchase id

Record the purchase before granting, in a store that is durable and atomic. The current
Roblox sample uses `UpdateAsync` on `PurchaseId`:

```lua
local function processReceipt(receipt)
	local success, granted = pcall(function()
		return purchaseHistory:UpdateAsync(receipt.PurchaseId, function(alreadyGranted)
			if alreadyGranted then return true end

			local player = Players:GetPlayerByUserId(receipt.PlayerId)
			if not player then return nil end

			grantProduct(player, receipt.ProductId)
			return true
		end)
	end)

	if success and granted == true then
		return Enum.ProductPurchaseDecision.PurchaseGranted
	end
	return Enum.ProductPurchaseDecision.NotProcessedYet
end
```

The `UpdateAsync` callback runs once per key at a time. If the value is already `true`, the
handler does not grant again. If the player is not on this server, it returns `nil` and the
receipt is retried later.

## The 2026 path

The newer `MarketplaceService:BindReceiptHandler` API handles several receipt types,
including developer products and Robux transfers. The same rule applies: grant exactly once,
keyed on the purchase or transfer id. The official sample for transfers uses
`DataStoreService:UpdateAsync` on `TransferRequestId` for that reason.

Two details are easy to miss:

- The handler runs in a `UpdateAsync` callback, so it must not yield. Do the grant with
  values already in memory, or make the grant itself part of the atomic write.
- `PromptProductPurchaseFinished` is not a purchase confirmation. Roblox's developer
  product guide says to use `ProcessReceipt`, because the prompt event does not mean the
  player paid.

## What to review

- Does the handler name `PurchaseId` (or `TransferRequestId`) before the write?
- Is the history write atomic against that id?
- Does a missing player return `NotProcessedYet` instead of granting to the wrong profile?
- Does the grant path itself write state twice, for example coins plus an inventory flag
  without a transaction?

The [ProcessReceipt reference](https://create.roblox.com/docs/reference/engine/classes/MarketplaceService#ProcessReceipt)
has the current sample. The [rule page](/Plut/rules/gb309/) states what the analyzer sees and
what it deliberately leaves to the code. The
[configuration guide](/Plut/getting-started/configuration/) shows how to enable the opt-in
receipt rule for a review.
