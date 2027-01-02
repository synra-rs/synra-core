//! Installation checks after the component and its capabilities have been verified.
use super::{Candidate, Manifest, Stage, Step, Verdict, VerifyError};

pub(super) fn check(
    candidate: &Candidate<'_>,
    manifest: &Manifest,
    steps: &mut Vec<Step>,
) -> Result<(), (Stage, VerifyError)> {
    // 9 · The dependency graph.
    if let Some(cycle) = candidate.dependencies.cycle_from(&manifest.id.to_string()) {
        return Err((
            Stage::DependencyAcyclic,
            VerifyError::DependencyCycle { cycle },
        ));
    }
    steps.push(Step {
        stage: Stage::DependencyAcyclic,
        verdict: Verdict::Pass,
        detail: format!(
            "{} dependency(ies) and no cycle",
            candidate.dependencies.len()
        ),
    });

    // 10 · The archive, which the caller has already planned — this asks whether one was planned at all.
    if candidate.artifacts.is_empty() {
        return Err((
            Stage::ArchiveLimits,
            VerifyError::ArchiveTooLarge {
                detail: "the package contains no runtime artifacts".to_owned(),
            },
        ));
    }
    steps.push(Step {
        stage: Stage::ArchiveLimits,
        verdict: Verdict::Pass,
        detail: format!("{} bytes of artifact", candidate.artifact.len()),
    });

    // 11 · This platform.
    let needed: Vec<String> = manifest
        .capabilities
        .iter()
        .filter(|declared| {
            declared.cap.starts_with("platform:") || declared.cap.starts_with("network:")
        })
        .map(|declared| declared.cap.clone())
        .filter(|capability| {
            let known = candidate
                .host
                .actions
                .iter()
                .any(|action| action == capability);
            let networked = candidate.host.has_network && capability.starts_with("network:");
            !known && !networked
        })
        .collect();
    let verdict = if needed.is_empty() {
        Verdict::Pass
    } else {
        Verdict::Warn
    };
    steps.push(Step {
        stage: Stage::PlatformApplicability,
        verdict,
        detail: if needed.is_empty() {
            format!(
                "everything it declares works on {}",
                candidate.host.platform
            )
        } else {
            format!(
                "{} cannot do {} on this {}",
                manifest.id,
                needed.join(", "),
                candidate.host.platform
            )
        },
    });
    Ok(())
}
