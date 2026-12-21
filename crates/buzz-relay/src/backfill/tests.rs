//! Unit tests for the relay's backfill registrations.

use buzz_db::activity::THREAD_ATTENTION_BACKFILL_ID;
use buzz_db::backfill::{BackfillId, EXAMPLE_BACKFILL_ID};

use super::{registrations, Catalog};

#[test]
fn thread_attention_backfill_is_registered_manual_only() {
    let id = BackfillId::new(THREAD_ATTENTION_BACKFILL_ID).expect("valid thread attention id");
    let regs = registrations(false).expect("registrations");
    let shipped = regs
        .iter()
        .find(|r| r.definition.id() == &id)
        .expect("thread attention backfill registered");
    assert!(
        !shipped.automatic,
        "ships with its write path and must be started manually"
    );
    let catalog = Catalog::new(regs, true).expect("catalog");
    assert!(catalog.definition(&id).is_some());
    assert!(
        !catalog.gates_readiness(&id),
        "manual backfill must not gate readiness"
    );
}

#[test]
fn the_example_definition_is_registered_only_when_enabled() {
    let id = BackfillId::new(EXAMPLE_BACKFILL_ID).expect("valid example id");

    let off = registrations(false).expect("registrations");
    assert!(
        !off.iter().any(|r| r.definition.id() == &id),
        "no example without the flag"
    );
    let catalog = Catalog::new(off, true).expect("catalog");
    assert!(catalog.definition(&id).is_none());

    let on = registrations(true).expect("registrations");
    let example = on
        .iter()
        .find(|r| r.definition.id() == &id)
        .expect("example registration");
    assert!(!example.automatic, "the example is never automatic");
    let catalog = Catalog::new(on, true).expect("catalog");
    let definition = catalog.definition(&id).expect("example registered");
    assert_eq!(definition.id(), &id);
    assert!(
        !catalog.gates_readiness(&id),
        "the example never holds readiness, even in automatic mode"
    );
}
