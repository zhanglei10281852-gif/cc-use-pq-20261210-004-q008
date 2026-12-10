// Recipient-side reconciliation for switch/rollback captures. The replayed
// analysis is the authority derived from the original records; the handed-over
// analysis is checked point by point so that transition samples can never be
// silently promoted to a whole approved image.

function observationIndex(analysis) {
  const index = new Map();
  for (const incident of analysis.incidents ?? []) {
    for (const point of incident.evidence ?? []) {
      index.set(point.sequence, { kind: 'resolved', incidentSequence: incident.sequence, point });
    }
    for (const point of incident.versioning?.observations ?? []) {
      index.set(point.sequence, { kind: 'ambiguous', incidentSequence: incident.sequence, point });
    }
  }
  return index;
}

// Compare any recorded version conclusions against a fresh replay and return
// every point where a transition observation was assigned a single image or
// where a resolved point disagrees with the replayed identity.
export function detectVersionMisattribution(recordedAnalysis, replayedAnalysis) {
  const expected = observationIndex(replayedAnalysis);
  const findings = [];
  for (const incident of recordedAnalysis.incidents ?? []) {
    const recordedPoints = [
      ...(incident.evidence ?? []).map((point) => ({ point, container: 'evidence' })),
      ...(incident.versioning?.observations ?? []).map((point) => ({
        point, container: 'versioning.observations',
      })),
    ];
    for (const { point, container } of recordedPoints) {
      const truth = expected.get(point.sequence);
      if (!truth) {
        findings.push({
          sequence: point.sequence,
          incidentSequence: incident.sequence,
          container,
          reason: 'recorded-point-not-in-replay',
          claimed: summarizeClaim(point),
        });
        continue;
      }
      if (truth.kind === 'ambiguous') {
        const claimsSingleVersion = point.status === 'resolved'
          || point.status === 'version-proven'
          || (point.buildId && !Array.isArray(point.candidates));
        if (claimsSingleVersion) {
          findings.push({
            sequence: point.sequence,
            incidentSequence: incident.sequence,
            container,
            reason: 'transition-sample-attributed-to-whole-image',
            expected: 'version-ambiguous',
            candidateRevisions: truth.point.candidates?.map((candidate) => candidate.revision) ?? [],
            claimed: summarizeClaim(point),
          });
        }
      } else if (truth.kind === 'resolved') {
        if (point.status !== 'resolved'
            || point.buildId !== truth.point.buildId
            || point.imageHash !== truth.point.imageHash) {
          findings.push({
            sequence: point.sequence,
            incidentSequence: incident.sequence,
            container,
            reason: 'version-identity-mismatch',
            expected: {
              status: 'resolved',
              revision: truth.point.revision ?? null,
              buildId: truth.point.buildId,
              imageHash: truth.point.imageHash,
            },
            claimed: summarizeClaim(point),
          });
        }
      }
    }
  }
  return findings;
}

function summarizeClaim(point) {
  return {
    status: point.status ?? null,
    revision: point.revision ?? null,
    image: point.image ?? null,
    buildId: point.buildId ?? null,
    imageHash: point.imageHash ?? null,
    candidates: Array.isArray(point.candidates)
      ? point.candidates.map((candidate) => candidate.revision)
      : null,
  };
}

export function buildVersionRecheck(recordedAnalysis, replayedAnalysis = recordedAnalysis) {
  const report = replayedAnalysis.versioning;
  if (!report || report.mode !== 'switch') {
    return null;
  }
  const confirmations = [];
  const transitionCases = [];
  for (const incident of replayedAnalysis.incidents) {
    const versioning = incident.versioning;
    if (!versioning) {
      continue;
    }
    if (versioning.verdict === 'proven') {
      const attribution = versioning.phase === 'rollback'
        ? 'restored-old-version'
        : versioning.phase === 'initial'
          ? 'pre-switch-old-version'
          : 'approved-new-version';
      for (const point of incident.evidence) {
        confirmations.push({
          attribution,
          incidentSequence: incident.sequence,
          sampleSequence: point.sequence,
          tick: point.tick,
          channel: point.channel,
          pc: point.pc,
          symbol: point.symbol,
          revision: point.revision ?? versioning.revision,
          image: point.image ?? versioning.image,
          buildId: point.buildId ?? versioning.buildId,
          imageHash: point.imageHash ?? versioning.imageHash,
          phase: versioning.phase,
        });
      }
    } else if (versioning.verdict === 'transition-ambiguous') {
      transitionCases.push({
        incidentSequence: incident.sequence,
        tripSequence: incident.sequence,
        tick: incident.tick,
        channel: incident.channel,
        readiness: incident.readiness,
        reasons: incident.reasons,
        observations: versioning.observations.map((point) => ({
          sequence: point.sequence,
          tick: point.tick,
          channel: point.channel,
          pc: point.pc,
          fileOffset: point.fileOffset,
          status: point.status,
          symbol: point.symbol ?? null,
          provableRevision: null,
          mappingVersion: point.mappingVersion
            ? { revision: point.mappingVersion.revision, phase: point.mappingVersion.phase,
              transitionSequence: point.mappingVersion.transitionSequence }
            : null,
          epochVersion: point.epochVersion
            ? { revision: point.epochVersion.revision, phase: point.epochVersion.phase,
              kind: point.epochVersion.transitionKind,
              transitionSequence: point.epochVersion.transitionSequence }
            : null,
          candidates: point.candidates.map((candidate) => ({
            ordinal: candidate.ordinal,
            revision: candidate.revision,
            image: candidate.image,
            buildId: candidate.buildId,
            imageHash: candidate.imageHash,
            symbol: candidate.symbol,
          })),
        })),
      });
    }
  }
  const misattributions = detectVersionMisattribution(recordedAnalysis, replayedAnalysis);
  return {
    mode: 'switch',
    slot: report.slot,
    approvedRevisions: report.revisions.map((revision) => ({
      ordinal: revision.ordinal,
      revision: revision.revision,
      name: revision.name,
      buildId: revision.buildId,
      sha256: revision.sha256,
      type: revision.type,
    })),
    transitionRecords: report.transitions,
    confirmations,
    transitionCases,
    misattributions,
    conclusion: misattributions.length
      ? 'misattribution-detected'
      : 'version-attributions-consistent',
  };
}
