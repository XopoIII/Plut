use super::findings;

#[test]
fn follows_a_vararg_handler() {
    assert_eq!(
        findings(
            "Remote.OnServerEvent:Connect(function(player, ...)\n\
             \tlocal amount = ...\n\
             \tplayer.leaderstats.Coins.Value -= amount\n\
             end)"
        ),
        1
    );
}

#[test]
fn follows_a_value_selected_from_varargs() {
    assert_eq!(
        findings(
            "Remote.OnServerEvent:Connect(function(player, ...)\n\
             \tif select(\"#\", ...) ~= 1 then return end\n\
             \tlocal amount = select(1, ...)\n\
             \tplayer.leaderstats.Coins.Value -= amount\n\
             end)"
        ),
        1
    );
}

#[test]
fn an_argument_count_check_does_not_validate_the_values() {
    assert_eq!(
        findings(
            "Remote.OnServerEvent:Connect(function(player, ...)\n\
             \tif select(\"#\", ...) < 2 then return end\n\
             \tlocal amount = select(1, ...)\n\
             \tplayer.leaderstats.Coins.Value -= amount\n\
             end)"
        ),
        1
    );
}

#[test]
fn a_multi_name_vararg_local_taints_every_name() {
    assert_eq!(
        findings(
            "Remote.OnServerEvent:Connect(function(player, ...)\n\
             \tlocal action, index = ...\n\
             \tplayer.leaderstats.Coins.Value = index\n\
             end)"
        ),
        1
    );
}

#[test]
fn follows_varargs_into_a_local_function() {
    assert_eq!(
        findings(
            "local function apply(player, ...)\n\
             \tlocal amount = select(1, ...)\n\
             \tplayer.leaderstats.Coins.Value -= amount\n\
             end\n\
             Remote.OnServerEvent:Connect(function(player, ...)\n\
             \tapply(player, ...)\n\
             end)"
        ),
        1
    );
}

#[test]
fn a_vararg_table_pack_keeps_taint() {
    assert_eq!(
        findings(
            "Remote.OnServerEvent:Connect(function(player, ...)\n\
             \tlocal packed = { ... }\n\
             \tplayer.leaderstats.Coins.Value = packed[1]\n\
             end)"
        ),
        1
    );
}

#[test]
fn ignores_varargs_after_a_type_guard() {
    assert_eq!(
        findings(
            "Remote.OnServerEvent:Connect(function(player, ...)\n\
             \tlocal raw = select(1, ...)\n\
             \tif typeof(raw) ~= \"number\" then return end\n\
             \tplayer.leaderstats.Coins.Value -= raw\n\
             end)"
        ),
        0
    );
}

#[test]
fn ignores_a_value_returned_by_a_validator_function() {
    assert_eq!(
        findings(
            "local function readAmount(...)\n\
             \tif select(\"#\", ...) ~= 1 then return nil end\n\
             \tlocal raw = select(1, ...)\n\
             \tif typeof(raw) ~= \"number\" then return nil end\n\
             \tlocal amount = raw :: number\n\
             \tif amount <= 0 or amount > 100 then return nil end\n\
             \treturn amount\n\
             end\n\
             Remote.OnServerEvent:Connect(function(player, ...)\n\
             \tlocal amount = readAmount(...)\n\
             \tplayer.leaderstats.Coins.Value -= amount\n\
             end)"
        ),
        0
    );
}

#[test]
fn fires_when_a_validator_function_returns_the_raw_value() {
    assert_eq!(
        findings(
            "local function readAmount(...)\n\
             \tlocal raw = select(1, ...)\n\
             \treturn raw\n\
             end\n\
             Remote.OnServerEvent:Connect(function(player, ...)\n\
             \tlocal amount = readAmount(...)\n\
             \tplayer.leaderstats.Coins.Value -= amount\n\
             end)"
        ),
        1
    );
}

#[test]
fn selector_count_is_not_tainted_content() {
    assert_eq!(
        findings(
            "Remote.OnServerEvent:Connect(function(player, ...)\n\
             \tlocal count = select(\"#\", ...)\n\
             \tplayer.leaderstats.Coins.Value = count\n\
             end)"
        ),
        0
    );
}

#[test]
fn a_multi_parameter_helper_is_not_a_sanitizer() {
    assert_eq!(
        findings(
            "local function pick(a, b)\n\
             \tif typeof(a) ~= \"number\" then return nil end\n\
             \treturn b\n\
             end\n\
             Remote.OnServerEvent:Connect(function(player, ...)\n\
             \tlocal amount = pick(1, select(1, ...))\n\
             \tplayer.leaderstats.Coins.Value -= amount\n\
             end)"
        ),
        1
    );
}
