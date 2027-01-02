use super::{
    CandidateChoice, Choice, DeviceId, NOW, RequestId, after_window, board, candidate, plugin,
    share,
};

#[test]
fn the_serialised_intent_carries_every_field_it_has() {
    // ★ Why the **key set** and not only a round trip.
    //
    // The equality assertions above catch a dropped field only when the fixture sets that field to something other than the
    // default. A `#[serde(skip)]` on an `Option` that happens to be `None` — `origin`, `request_id` — round-trips perfectly
    // and loses the field the moment it is not `None`. That was demonstrated: skipping `origin` failed exactly one of the
    // tests above, and the four that assert whole-value equality stayed green.
    //
    // The key set does not depend on any value, so a field cannot be dropped without this failing.
    let mut board = board();
    let (id, ..) = board.raise(
        share(),
        Choice::AlwaysAsk,
        Some(DeviceId::new()),
        Some(RequestId::new()),
        NOW,
    );
    let json: serde_json::Value =
        serde_json::to_value(board.get(id).expect("raised")).expect("an intent serialises");

    let keys: Vec<&str> = json
        .as_object()
        .expect("an intent is an object")
        .keys()
        .map(String::as_str)
        .collect();

    assert_eq!(
        keys,
        vec![
            "id",
            "trace",
            "source",
            "state",
            "choice",
            "created_at_ms",
            "request_id",
            "origin"
        ],
        "every field, whether or not this fixture gave it a value"
    );
}

#[test]
fn the_states_that_carry_something_carry_all_of_it() {
    // The three states with more than one piece of data. A state that dropped `candidates` would round-trip as itself and
    // restore an intent that had forgotten every answer it had received — and a user would be asked to choose from nothing.
    let mut board = board();
    let (id, ..) = board.raise(share(), Choice::Automatic, None, None, NOW);
    // ★ No suggested target, because a candidate that names a device is confirmed rather than asked about — the board only
    // asks when it has to. The first version of this test offered a targeted candidate and then asserted a `Choosing`
    // state that the board had correctly skipped.
    let _ = board.offer(id, candidate("@acme/browser", "open", None));

    let matching: serde_json::Value =
        serde_json::to_value(&board.get(id).expect("matching").state).expect("json");
    let keys: Vec<&str> = matching["Matching"]
        .as_object()
        .expect("a variant object")
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(
        keys,
        vec!["deadline_ms", "candidates"],
        "a deadline and what has answered so far"
    );
    assert_eq!(
        matching["Matching"]["candidates"]
            .as_array()
            .expect("an array")
            .len(),
        1,
        "and the answer that arrived is in it"
    );

    let _ = board.settle(id, after_window());
    let choosing: serde_json::Value =
        serde_json::to_value(&board.get(id).expect("choosing").state).expect("json");
    let keys: Vec<&str> = choosing["Choosing"]
        .as_object()
        .expect("a variant object")
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(
        keys,
        vec!["candidates"],
        "the same answers, waiting for a person"
    );

    let _ = board
        .choose(id, &CandidateChoice::new(plugin("@acme/browser"), "open"))
        .expect("chosen");
    // ★ A chosen candidate is not yet a confirmation: the board still needs to be told *where* to run it, and it is
    // `aim` that supplies that. The first version of this test expected `Confirming` immediately after `choose` and was
    // wrong about the sequence — which is the point of driving the board the way a caller does.
    let target = DeviceId::new();
    let _ = board.aim(id, target).expect("aimed");
    let confirming: serde_json::Value =
        serde_json::to_value(&board.get(id).expect("confirming").state).expect("json");
    let keys: Vec<&str> = confirming["Confirming"]
        .as_object()
        .expect("a variant object")
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(
        keys,
        vec!["candidate", "target"],
        "what is about to run, and where"
    );
    assert_eq!(
        confirming["Confirming"]["target"]
            .as_str()
            .expect("a device id"),
        target.to_string(),
        "and the device the user chose"
    );
}
