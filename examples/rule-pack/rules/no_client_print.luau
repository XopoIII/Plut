-- A pack rule: client code must not print.
--
-- Run it with `[custom] include = ["examples/rule-pack/rules"]`, then
-- `plut rules check` and `plut rules test`.
return {
	id = "C101",
	name = "no-client-print",
	summary = "Client code must not print.",
	severity = "warning",
	contexts = { "client" },
	check = function(file, api)
		local findings = {}
		for _, token in api.tokens(file) do
			if token.kind == "name" and token.text == "print" then
				table.insert(findings, {
					line = token.line,
					column = token.column,
					message = "client code must not print",
				})
			end
		end
		return findings
	end,
}
