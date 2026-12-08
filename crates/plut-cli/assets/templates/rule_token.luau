-- %NAME%: one sentence describing the convention this rule enforces.
return {
	id = "%ID%",
	name = "%NAME%",
	summary = "one sentence describing the convention",
	severity = "warning",
	check = function(file, api)
		local findings = {}
		for _, token in api.tokens(file) do
			if token.kind == "name" and token.text == "print" then
				table.insert(findings, {
					line = token.line,
					column = token.column,
					message = "replace print with the project logger",
				})
			end
		end
		return findings
	end,
}
