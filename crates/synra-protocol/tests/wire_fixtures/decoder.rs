use super::fixtures;
use synra_protocol::frame::FrameDecoder;

#[test]
fn the_decoder_accepts_exactly_these_bytes() {
    for fixture in fixtures() {
        let mut decoder = FrameDecoder::new();
        decoder
            .push_slice(fixture.bytes)
            .unwrap_or_else(|error| panic!("{}: rejected as input: {error}", fixture.name));
        let decoded = decoder
            .next_frame()
            .unwrap_or_else(|error| panic!("{}: does not decode: {error}", fixture.name))
            .unwrap_or_else(|| panic!("{}: decoded to nothing and did not error", fixture.name));

        assert_eq!(
            decoded, fixture.frame,
            "{}: decoded to a different frame",
            fixture.name
        );
        assert_eq!(decoder.buffered(), 0, "{}: left bytes behind", fixture.name);
    }
}

/// A frame split across reads must decode the same as one that arrived whole.
///
/// This is the case a round trip within a single process never exercises: TCP hands over whatever it has, so every
/// length boundary in this file is a boundary a real peer can land on.
#[test]
fn every_fixture_decodes_when_split_at_every_boundary() {
    for fixture in fixtures() {
        let bytes = fixture.bytes;
        for split in 1..bytes.len() {
            let mut decoder = FrameDecoder::new();
            // Nothing must come out of the first part, whatever the boundary happens to be.
            decoder.push_slice(&bytes[..split]).unwrap_or_else(|error| {
                panic!("{}: split at {split} rejected: {error}", fixture.name)
            });
            let early = decoder.next_frame().unwrap_or_else(|error| {
                panic!("{}: split at {split} errored: {error}", fixture.name)
            });
            assert!(
                early.is_none(),
                "{}: split at {split} produced a frame before the last byte",
                fixture.name
            );

            decoder.push_slice(&bytes[split..]).unwrap_or_else(|error| {
                panic!("{}: rest after {split} rejected: {error}", fixture.name)
            });
            let decoded = decoder
                .next_frame()
                .unwrap_or_else(|error| {
                    panic!("{}: rest after {split} errored: {error}", fixture.name)
                })
                .unwrap_or_else(|| {
                    panic!(
                        "{}: nothing decoded after splitting at {split}",
                        fixture.name
                    )
                });
            assert_eq!(decoded, fixture.frame, "{}: split at {split}", fixture.name);
        }
    }
}

/// Two frames in one read must both come out, in order.
#[test]
fn frames_that_arrive_together_are_returned_in_order() {
    let all = fixtures();
    let mut stream = Vec::new();
    for fixture in &all {
        stream.extend_from_slice(fixture.bytes);
    }

    let mut decoder = FrameDecoder::new();
    decoder
        .push_slice(&stream)
        .expect("the concatenation is valid input");
    for fixture in &all {
        let decoded = decoder
            .next_frame()
            .unwrap_or_else(|error| panic!("{}: {error}", fixture.name))
            .unwrap_or_else(|| panic!("{}: ran out of frames", fixture.name));
        assert_eq!(
            decoded, fixture.frame,
            "{}: out of order or altered",
            fixture.name
        );
    }
    assert!(
        decoder
            .next_frame()
            .expect("no error after the last frame")
            .is_none(),
        "the decoder produced a frame nobody wrote"
    );
}
