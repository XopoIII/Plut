//! Cross-module trust-boundary coverage.

mod support;

use plut_rules::trust_boundary_coverage;

use support::fixture;

#[test]
fn a_handler_that_reaches_a_module_sink_is_covered() {
    let fixture = fixture(
        "local Handlers = require(script.Parent.Handlers)\n\
         Remote.OnServerEvent:Connect(function(player, amount)\n\
         \tHandlers.set(player, amount)\n\
         end)",
        "local Handlers = {}\n\
         function Handlers.set(player, amount)\n\
         \tDataStore:SetAsync(\"key\", amount)\n\
         end\n\
         return Handlers",
    );

    let coverage = trust_boundary_coverage(&fixture.project, &fixture.sources, &[]);

    assert_eq!(coverage.handlers, 1);
    assert_eq!(coverage.client_argument, 1);
    assert_eq!(coverage.tainted_argument, 1);
    assert_eq!(coverage.reaching_sink, 1);
}

#[test]
fn a_configured_sink_counts_as_reached() {
    let fixture = fixture(
        "local Asked = require(script.Parent.Handlers)\n\
         Remote.OnServerEvent:Connect(function(player, amount)\n\
         \tAsked.route(player, amount)\n\
         end)",
        "local Asked = {}\n\
         function Asked.route(player, amount)\n\
         \tAsked.write(amount)\n\
         end\n\
         function Asked.write(amount)\n\
         end\n\
         return Asked",
    );

    let plain = trust_boundary_coverage(&fixture.project, &fixture.sources, &[]);
    assert_eq!(plain.reaching_sink, 0);

    let extra = vec!["Asked.write".to_owned()];
    let configured = trust_boundary_coverage(&fixture.project, &fixture.sources, &extra);
    assert_eq!(configured.reaching_sink, 1);
}

#[test]
fn a_dot_call_sink_is_counted() {
    let fixture = fixture(
        "Remote.OnServerEvent:Connect(function(player, amount)\n\
         \tWire.Fire(amount)\n\
         end)",
        "return {}",
    );

    let coverage = trust_boundary_coverage(&fixture.project, &fixture.sources, &[]);
    assert_eq!(coverage.tainted_argument, 1);
    assert_eq!(coverage.reaching_sink, 1);
}

#[test]
fn a_handler_with_a_clean_module_call_is_not_covered() {
    let fixture = fixture(
        "local Handlers = require(script.Parent.Handlers)\n\
         Remote.OnServerEvent:Connect(function(player)\n\
         \tHandlers.set(player, 10)\n\
         end)",
        "local Handlers = {}\n\
         function Handlers.set(player, amount)\n\
         \tDataStore:SetAsync(\"key\", amount)\n\
         end\n\
         return Handlers",
    );

    let coverage = trust_boundary_coverage(&fixture.project, &fixture.sources, &[]);

    assert_eq!(coverage.handlers, 1);
    assert_eq!(coverage.tainted_argument, 0);
    assert_eq!(coverage.reaching_sink, 0);
}

#[test]
fn a_vararg_handler_counts_as_having_a_client_argument() {
    let fixture = fixture(
        "Remote.OnServerEvent:Connect(function(player, ...)\n\
         \tlocal amount = select(1, ...)\n\
         \tDataStore:SetAsync(\"key\", amount)\n\
         end)",
        "return {}",
    );

    let coverage = trust_boundary_coverage(&fixture.project, &fixture.sources, &[]);

    assert_eq!(coverage.handlers, 1);
    assert_eq!(coverage.client_argument, 1);
    assert_eq!(coverage.tainted_argument, 1);
    assert_eq!(coverage.reaching_sink, 1);
}
