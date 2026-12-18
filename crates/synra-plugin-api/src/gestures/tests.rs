use super::*;

const AREA: Surface = Surface {
    view_id: 1,
    generation: 1,
    node: 0,
    width: 40.,
    height: 40.,
    scale: 1.,
};
const A: Contact = Contact {
    id: 2,
    x: 13.75,
    y: 0.,
};
const B: Contact = Contact {
    id: 7,
    x: -4.,
    y: 19.,
};

fn row(id: u64, kind: Kind, points: Contacts) -> Sample {
    Sample {
        first_id: id,
        id,
        time_us: 20,
        kind,
        points,
    }
}

#[test]
fn rejects_unbounded_data_and_hides_contacts_from_diagnostics() {
    let first = row(1, Kind::Down, Contacts::One(A));
    for area in [
        Surface {
            generation: 0,
            ..AREA
        },
        Surface {
            scale: f64::INFINITY,
            ..AREA
        },
        Surface { height: 0., ..AREA },
        Surface {
            width: f64::NAN,
            ..AREA
        },
    ] {
        assert!(Batch::new(area, vec![first]).is_none());
    }
    assert!(Batch::new(AREA, vec![]).is_none());
    let mut samples: Vec<_> = (1..=8)
        .map(|id| row(id, Kind::Move, Contacts::One(A)))
        .collect();
    let batch = Batch::new(AREA, samples.clone()).unwrap();
    assert!(!format!("{batch:?}").contains("13.75"));
    samples.push(row(9, Kind::Move, Contacts::One(A)));
    assert!(Batch::new(AREA, samples).is_none());
    for invalid in [
        Contacts::Empty,
        Contacts::Two([A, A]),
        Contacts::One(Contact { x: f64::NAN, ..A }),
        Contacts::One(Contact {
            y: f64::INFINITY,
            ..B
        }),
    ] {
        assert!(
            Batch::new(
                AREA,
                vec![Sample {
                    points: invalid,
                    ..first
                }]
            )
            .is_none()
        );
    }
}

#[test]
fn rejects_gaps_clock_reversal_and_contact_substitution() {
    let down = row(1, Kind::Down, Contacts::One(A));
    let moved = row(2, Kind::Move, Contacts::One(A));
    for next in [
        Sample {
            time_us: 19,
            ..moved
        },
        Sample {
            first_id: 1,
            ..moved
        },
        Sample {
            first_id: 3,
            id: 3,
            ..moved
        },
        Sample { id: 1, ..moved },
        Sample {
            points: Contacts::One(B),
            ..moved
        },
        row(2, Kind::Up, Contacts::Empty),
        row(2, Kind::Down, Contacts::One(B)),
    ] {
        assert!(Batch::new(AREA, vec![down, next]).is_none());
    }
    let last = row(2, Kind::FinalPosition, Contacts::One(A));
    assert!(Batch::new(AREA, vec![down, last, row(3, Kind::Hold, Contacts::One(A))]).is_none());
    assert!(Batch::new(AREA, vec![down, last, row(3, Kind::Up, Contacts::Empty)]).is_some());
}

#[test]
fn a_lift_can_span_batches_and_contact_order_is_not_identity() {
    let down = row(1, Kind::Down, Contacts::Two([A, B]));
    let last = row(2, Kind::FinalPosition, Contacts::Two([B, A]));
    let up = row(3, Kind::Up, Contacts::One(A));
    assert!(Batch::new(AREA, vec![down, last, up]).is_some());
    assert!(Batch::new(AREA, vec![down, last]).is_some());
    assert!(Batch::new(AREA, vec![up]).is_some());
    let other = Contact { id: 99, ..A };
    assert!(Batch::new(AREA, vec![last, row(3, Kind::Up, Contacts::One(other))]).is_none());
}
