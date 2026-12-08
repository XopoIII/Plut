-- %NAME%: one sentence describing the data flow this rule follows.
return {
	id = "%ID%",
	name = "%NAME%",
	summary = "one sentence describing the data flow this rule follows",
	severity = "error",
	requires = { "ast", "taint" },
	check = function(file, api)
		local ast = api.ast(file)
		if not ast then
			return nil
		end

		local findings = {}
		for _, call in ast:findAll(function(node)
			return node.kind == "FunctionCall" and node.name == "print"
		end) do
			local arguments = call:arguments()
			if arguments and arguments[1] and api.is_tainted(arguments[1]) then
				table.insert(findings, {
					line = call.line,
					column = call.column,
					message = "client-controlled data reaches print",
				})
			end
		end
		return findings
	end,
}
