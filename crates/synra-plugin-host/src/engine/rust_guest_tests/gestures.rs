use super::{CallBudget, CallOutcome, Work};
use crate::engine::types::PluginInstance;
use synra_plugin_api::gestures::{Batch, Contact, Contacts, Kind, Sample, Surface};

pub(super) fn exercise(instance: &mut dyn PluginInstance) {
    let surface = Surface {
        view_id: 9,
        generation: 1 << 35,
        node: 3,
        width: 320.,
        height: 640.,
        scale: 2.5,
    };
    let time = 1 << 45;
    let a = Contact {
        id: 3,
        x: -0.5,
        y: 27.25,
    };
    let b = Contact {
        id: 5,
        x: 9.75,
        y: 32.,
    };
    let start = Sample {
        first_id: 1,
        id: 1,
        time_us: time,
        kind: Kind::Down,
        points: Contacts::One(a),
    };
    let second = Sample {
        first_id: 2,
        id: 2,
        points: Contacts::Two([b, a]),
        ..start
    };
    let moved = Sample {
        first_id: 3,
        id: 5,
        time_us: time + 789,
        kind: Kind::Move,
        points: Contacts::Two([a, b]),
    };
    let mut run = |area, samples| {
        let call = Work::Gestures(Batch::new(area, samples).unwrap());
        instance
            .call(&call, CallBudget::from_quota(&crate::Quota::default()))
            .unwrap()
    };
    assert_eq!(
        run(surface, vec![start, second, moved]),
        CallOutcome::HoldUntil(Some(time + 789 + 120_000))
    );
    let released = Sample {
        first_id: 9,
        id: 9,
        time_us: time + 300_000,
        kind: Kind::Up,
        points: Contacts::Empty,
    };
    assert!(matches!(
        run(Surface { generation: 1, ..surface }, vec![released]),
        CallOutcome::Failed { code, .. } if code == "staleView"
    ));
    assert!(matches!(
        run(surface, vec![start]),
        CallOutcome::Failed { code, .. } if code == "viewRejected"
    ));
    assert_eq!(run(surface, vec![released]), CallOutcome::HoldUntil(None));
}
