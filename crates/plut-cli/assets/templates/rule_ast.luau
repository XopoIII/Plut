-- %NAME%: one sentence describing the syntax this rule looks for.
return {
	id = "%ID%",
	name = "%NAME%",
	summary = "one sentence describing the syntax this rule looks for",
	severity = "warning",
	requires = { "ast" },
	check = function(file, api)
		local ast = api.ast(file)
		if not ast then
			return nil
		end

		local findings = {}
		for _, call in ast:findAll(function(node)
			return node.kind == "FunctionCall" and node.name == "print"
		end) do
			table.insert(findings, {
				line = call.line,
				column = call.column,
				message = "replace print with the project logger",
			})
		end
		return findings
	end,
}
