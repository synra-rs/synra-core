//! The caller owns every input allocation. Results contain only fixed-size scalars.
use super::super::bindings::synra::plugin::types::{
    Contact, Contacts, GestureBatch, GestureSample, SampleKind, ViewError,
};
use super::{CallFailure, CallOutcome, EngineInstance, views::refusal};
use synra_plugin_api::gestures::{self, Batch, Kind};
use wasmtime::component::Func;

const fn point(p: gestures::Contact) -> Contact {
    Contact {
        id: p.id,
        x: p.x,
        y: p.y,
    }
}

const fn sample(s: &gestures::Sample) -> GestureSample {
    GestureSample {
        first_id: s.first_id,
        id: s.id,
        time_us: s.time_us,
        kind: match s.kind {
            Kind::Down => SampleKind::Down,
            Kind::Move => SampleKind::Move,
            Kind::FinalPosition => SampleKind::FinalPosition,
            Kind::Up => SampleKind::Up,
            Kind::Hold => SampleKind::Hold,
        },
        points: match s.points {
            gestures::Contacts::Empty => Contacts::Empty,
            gestures::Contacts::One(p) => Contacts::One(point(p)),
            gestures::Contacts::Two([a, b]) => Contacts::Two((point(a), point(b))),
        },
    }
}

impl EngineInstance {
    pub(super) fn invoke_gestures(
        &mut self,
        export: Func,
        batch: &Batch,
    ) -> Result<CallOutcome, CallFailure> {
        let area = batch.surface();
        let input = GestureBatch {
            view_id: area.view_id,
            generation: area.generation,
            node: area.node,
            width: area.width,
            height: area.height,
            scale: area.scale,
            samples: batch.samples().iter().map(sample).collect(),
        };
        let (answer,) = self.invoke::<_, (Result<Option<u64>, ViewError>,)>(export, (input,))?;
        Ok(match answer {
            Ok(deadline) => CallOutcome::HoldUntil(deadline),
            Err(error) => refusal(error),
        })
    }
}
