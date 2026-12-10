import assert from 'node:assert/strict';
import { after, before, test } from 'node:test';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildController, nativeEvents, writeBundle } from '../fixtures/bundle.js';
import { buildSwitchVersions, writeSwitchBundle } from '../fixtures/switch.js';
import { analyzeBundle } from '../src/case/analysis.js';
import { auditHandover } from '../src/case/audit.js';
import { parseManifest } from '../src/case/input.js';
import { CaseStore, verifyPacketFile } from '../src/case/store.js';
import { buildVersionRecheck, detectVersionMisattribution } from '../src/case/version-recheck.js';
import { encodeFrame, FrameReader } from '../src/wire/frame.js';

let directory;
let versions;
let controller;

before(async () => {
  directory = await mkdtemp(join(tmpdir(), 'charge-switch-tests-'));
  versions = await buildSwitchVersions(join(directory, 'switch-images'));
  controller = await buildController(join(directory, 'native-image'));
});

after(async () => {
  await rm(directory, { recursive: true, force: true });
});

async function switchWork(name, overrides = {}) {
  const base = await mkdtemp(join(directory, name + '-'));
  const bundle = join(base, 'bundle');
  const root = join(base, 'cases');
  const written = await writeSwitchBundle(bundle, versions, { caseId: name, ...overrides });
  return {
    base, bundle, root, manifest: written.manifest, events: written.events,
    store: new CaseStore(root), id: name,
  };
}

function decision(id, incident, action, note) {
  return { id, incident, operator: 'maintenance-lead', action, note };
}

test('切换记录把同一地址上的观察区分为旧版充分、过渡不明与回退恢复', async () => {
  const work = await switchWork('switch-classify');
  const analysis = await analyzeBundle(work.bundle);

  assert.equal(analysis.versioning.mode, 'switch');
  assert.deepEqual(analysis.versioning.revisions.map((item) => [item.ordinal, item.revision, item.buildId]),
    [[1, 'v1', versions.v1.buildId], [2, 'v2', versions.v2.buildId]]);
  assert.deepEqual(analysis.versioning.transitions.map((record) =>
    [record.sequence, record.kind, record.imageOrdinal, record.revision]),
  [[6, 'switch', 2, 'v2'], [17, 'rollback', 1, 'v1']]);
  assert.deepEqual(analysis.diagnostics.sampleStatuses, { resolved: 6, 'version-ambiguous': 2 });

  const [oldIncident, transitionIncident, newIncident, restoredIncident] = analysis.incidents;
  assert.deepEqual(analysis.incidents.map((item) => item.sequence), [4, 9, 15, 22]);

  // 情况一：切换前旧版证据充分，地址与函数均可绑定到已批准 v1。
  assert.equal(oldIncident.readiness, 'eligible');
  assert.deepEqual(oldIncident.reasons, []);
  assert.deepEqual(oldIncident.evidence.map((point) =>
    [point.sequence, point.symbol, point.revision, point.versionPhase, point.buildId]),
  [[2, 'thermal_guard', 'v1', 'initial', versions.v1.buildId],
    [3, 'thermal_guard', 'v1', 'initial', versions.v1.buildId]]);
  assert.equal(oldIncident.versioning.verdict, 'proven');
  assert.equal(oldIncident.versioning.revision, 'v1');
  assert.equal(oldIncident.recovery.sequence, 5);

  // 情况二：保护采样落在切换记录之后、新映射证据之前的过渡期。地址未变、
  // 同名函数在两个批准版本中同址存在，但实际版本无法证明，只能暂缓。
  assert.equal(transitionIncident.readiness, 'hold');
  assert.deepEqual(transitionIncident.reasons, ['insufficient-attribution', 'version-transition']);
  assert.deepEqual(transitionIncident.evidence, []);
  assert.equal(transitionIncident.versioning.verdict, 'transition-ambiguous');
  assert.deepEqual(transitionIncident.versioning.observations.map((point) =>
    [point.sequence, point.status, point.symbol, point.pc,
      point.candidates.map((candidate) => candidate.revision)]),
  [[7, 'version-ambiguous', 'thermal_guard', '0x' + versions.v1.pc.toString(16), ['v1', 'v2']],
    [8, 'version-ambiguous', 'thermal_guard', '0x' + versions.v1.pc.toString(16), ['v1', 'v2']]]);
  const firstObservation = transitionIncident.versioning.observations[0];
  assert.equal(firstObservation.mappingVersion.revision, 'v1');
  assert.equal(firstObservation.mappingVersion.phase, 'initial');
  assert.equal(firstObservation.epochVersion.revision, 'v2');
  assert.equal(firstObservation.epochVersion.phase, 'switch');
  assert.equal(firstObservation.epochVersion.transitionSequence, 6);
  assert.deepEqual(firstObservation.candidates.map((candidate) => candidate.buildId),
    [versions.v1.buildId, versions.v2.buildId]);
  // 过渡停机本身有恢复事件，但版本不明不被恢复结论解围。
  assert.equal(transitionIncident.recovery.sequence, 10);

  // 切换完成并有新映射佐证后，新映像版本可充分证明。
  assert.equal(newIncident.readiness, 'eligible');
  assert.deepEqual(newIncident.evidence.map((point) => [point.sequence, point.revision,
    point.versionPhase]), [[13, 'v2', 'switch'], [14, 'v2', 'switch']]);
  assert.equal(newIncident.versioning.revision, 'v2');

  // 情况三：回退记录与重新映射之后，同一地址恢复为旧版 v1，完整停机可查。
  assert.equal(restoredIncident.readiness, 'eligible');
  assert.deepEqual(restoredIncident.reasons, []);
  assert.deepEqual(restoredIncident.evidence.map((point) => [point.sequence, point.revision,
    point.versionPhase, point.buildId]),
  [[20, 'v1', 'rollback', versions.v1.buildId],
    [21, 'v1', 'rollback', versions.v1.buildId]]);
  assert.equal(restoredIncident.versioning.phase, 'rollback');
  assert.equal(restoredIncident.recovery.sequence, 23);
});

test('切换案件进入正常接案复核移交流程，收件人复验确认旧证据并守卫错归', async () => {
  const work = await switchWork('switch-handover');
  const analysis = await analyzeBundle(work.bundle);
  await work.store.register(analysis);

  const inspecting = await work.store.inspect(work.id);
  assert.equal(inspecting.versioning.mode, 'switch');
  assert.deepEqual(inspecting.incidents.map((item) => item.sequence), [4, 9, 15, 22]);

  // 过渡期停机不允许 accept：版本不明的结论在办理入口即被拒绝，版本仍为 0。
  await assert.rejects(
    work.store.decide(work.id, 0, decision('review-transition-try', 9, 'accept',
      '地址没变就按新映像归给过渡期样本')), /只能暂缓/);
  assert.equal((await work.store.inspect(work.id)).revision, 0);
  // 按停机序号顺序办理：预期版本随复核条目递增。
  const d1 = await work.store.decide(work.id, 0,
    decision('review-old', 4, 'accept', '切换前 thermal_guard 由 v1 映射证明'));
  assert.equal(d1.revision, 1);
  await assert.rejects(
    work.store.decide(work.id, 1, decision('review-transition-bad', 9, 'accept',
      '地址没变，按新映像 v2 归给过渡期样本')), /只能暂缓/);
  const d2 = await work.store.decide(work.id, 1,
    decision('review-transition-hold', 9, 'hold', '过渡期同址同名函数无法证明版本，暂缓'));
  assert.equal(d2.revision, 2);
  await work.store.decide(work.id, 2,
    decision('review-new', 15, 'accept', '新映射证据建立后 v2 函数证据充分'));
  await work.store.decide(work.id, 3,
    decision('review-rollback', 22, 'accept', '回退重映射后恢复 v1，停机完整'));

  const packetPath = join(work.base, 'switch-handover.json');
  const receipt = await work.store.export(work.id, packetPath);
  assert.equal(receipt.accepted, 3);
  assert.equal(receipt.held, 1);
  assert.deepEqual(await verifyPacketFile(packetPath, receipt.sha256), receipt);

  // 收件人持有移交包与切换/回退原始记录，执行 audit 复验。
  const audited = await auditHandover(packetPath, work.bundle, receipt.sha256);
  assert.equal(audited.replayedEvents, 23);
  const recheck = audited.versionRecheck;
  assert.ok(recheck, '切换案件 audit 必须返回版本归属复验');
  assert.equal(recheck.conclusion, 'version-attributions-consistent');
  assert.deepEqual(recheck.misattributions, []);

  const confirmations = recheck.confirmations;
  const oldEvidence = confirmations.filter((item) => item.attribution === 'pre-switch-old-version');
  assert.deepEqual(oldEvidence.map((item) => [item.incidentSequence, item.sampleSequence,
    item.symbol, item.revision, item.buildId]),
  [[4, 2, 'thermal_guard', 'v1', versions.v1.buildId],
    [4, 3, 'thermal_guard', 'v1', versions.v1.buildId]]);
  const restoredEvidence = confirmations.filter((item) =>
    item.attribution === 'restored-old-version');
  assert.deepEqual(restoredEvidence.map((item) => [item.incidentSequence, item.sampleSequence,
    item.revision, item.phase]),
  [[22, 20, 'v1', 'rollback'], [22, 21, 'v1', 'rollback']]);
  const newEvidence = confirmations.filter((item) => item.attribution === 'approved-new-version');
  assert.deepEqual(newEvidence.map((item) => [item.sampleSequence, item.revision]),
  [[13, 'v2'], [14, 'v2']]);

  assert.equal(recheck.transitionCases.length, 1);
  const transitionCase = recheck.transitionCases[0];
  assert.equal(transitionCase.incidentSequence, 9);
  assert.equal(transitionCase.readiness, 'hold');
  assert.deepEqual(transitionCase.reasons, ['insufficient-attribution', 'version-transition']);
  assert.deepEqual(transitionCase.observations.map((item) => item.sequence), [7, 8]);
  for (const observation of transitionCase.observations) {
    assert.equal(observation.provableRevision, null);
    assert.deepEqual(observation.candidates.map((candidate) => candidate.revision), ['v1', 'v2']);
  }

  // 同一案件库重新打开后，已交接的旧版结论与复核链仍可确认。
  const reopened = await new CaseStore(work.root).inspect(work.id);
  assert.equal(reopened.revision, 4);
  assert.deepEqual(reopened.incidents.map((item) => [item.sequence, item.decision.action]),
  [[4, 'accept'], [9, 'hold'], [15, 'accept'], [22, 'accept']]);
});

test('复验器识别把过渡期样本错归给整份新映像的结论', async () => {
  const work = await switchWork('switch-misattribution');
  const analysis = await analyzeBundle(work.bundle);
  const forged = structuredClone(analysis);
  const transition = forged.incidents.find((item) => item.sequence === 9);
  // 错误结论：把 seq 7 的过渡期观察改写成已由新映像 v2 定位的函数证据。
  const claimed = transition.versioning.observations[0];
  Object.assign(claimed, {
    status: 'resolved',
    revision: 'v2',
    image: 'controller-new',
    buildId: versions.v2.buildId,
    imageHash: versions.v2.sha256,
    candidates: undefined,
  });
  delete claimed.candidates;
  const findings = detectVersionMisattribution(forged, analysis);
  assert.equal(findings.length, 1);
  assert.equal(findings[0].sequence, 7);
  assert.equal(findings[0].incidentSequence, 9);
  assert.equal(findings[0].reason, 'transition-sample-attributed-to-whole-image');
  assert.deepEqual(findings[0].candidateRevisions, ['v1', 'v2']);
  assert.equal(findings[0].claimed.revision, 'v2');
  const recheck = buildVersionRecheck(forged, analysis);
  assert.equal(recheck.conclusion, 'misattribution-detected');
  assert.equal(recheck.misattributions.length, 1);

  // 把过渡期点混入正式 evidence 并声称 v2 同样被识别。
  const forgedEvidence = structuredClone(analysis);
  const target = forgedEvidence.incidents.find((item) => item.sequence === 9);
  target.evidence = [{
    ...target.versioning.observations[1],
    status: 'resolved',
    revision: 'v2',
    image: 'controller-new',
    buildId: versions.v2.buildId,
    imageHash: versions.v2.sha256,
  }];
  const evidenceFindings = detectVersionMisattribution(forgedEvidence, analysis);
  assert.ok(evidenceFindings.some((finding) => finding.sequence === 8
    && finding.reason === 'transition-sample-attributed-to-whole-image'));
});

test('同一案件库可反复接案不同切换来件，单映像固定版本旧采集继续可查', async () => {
  const root = join(directory, 'shared-cases');
  const store = new CaseStore(root);

  const first = await switchWork('switch-incoming-a');
  await store.register(await analyzeBundle(first.bundle));

  const second = await switchWork('switch-incoming-b', {
    station: 'another-bench',
    boot: 'switch-bench-02',
    pid: 8123,
  });
  await store.register(await analyzeBundle(second.bundle));

  const legacyBase = await mkdtemp(join(directory, 'legacy-'));
  const legacyBundle = join(legacyBase, 'bundle');
  const native = nativeEvents(controller.executable);
  await writeBundle(legacyBundle, controller, native, { caseId: 'legacy-fixed' });
  await store.register(await analyzeBundle(legacyBundle));

  const a = await store.inspect('switch-incoming-a');
  const b = await store.inspect('switch-incoming-b');
  const legacy = await store.inspect('legacy-fixed');
  assert.equal(a.versioning.mode, 'switch');
  assert.equal(b.versioning.mode, 'switch');
  assert.equal(b.versioning.slot, 1);
  assert.equal(b.incidents.length, 4);
  assert.equal(legacy.versioning, null);
  assert.equal(legacy.incidents.length, 2);
  const thermalEvidence = legacy.incidents[0].evidence[0];
  assert.deepEqual(Object.keys(thermalEvidence).sort(), [
    'buildId', 'channel', 'displacement', 'fileOffset', 'image', 'imageAddress',
    'imageHash', 'mapSequence', 'pc', 'sequence', 'slot', 'status', 'symbol', 'tick',
  ]);
  assert.equal(thermalEvidence.revision, undefined);
  assert.equal(thermalEvidence.versionPhase, undefined);

  // 重复导入同一切换来件复用既有案件。
  const repeat = await store.register(await analyzeBundle(first.bundle));
  assert.equal(repeat.caseId, 'switch-incoming-a');
  assert.equal(repeat.revision, 0);
});

test('切换与回退帧按新事件码往返，非法目标声明被拒绝', () => {
  const decode = (frames) => {
    const reader = new FrameReader();
    return [...frames.flatMap((frame) => [...reader.push(frame)])];
  };
  const switchFrame = encodeFrame({
    kind: 'switch', sequence: 6, tick: 70n, pid: 7319, slot: 1, imageOrdinal: 2,
  });
  const rollbackFrame = encodeFrame({
    kind: 'rollback', sequence: 17, tick: 170n, pid: 7319, slot: 1, imageOrdinal: 1,
  });
  const decoded = decode([switchFrame, rollbackFrame]);
  assert.deepEqual(decoded.map(({ kind, sequence, slot, imageOrdinal }) =>
    [kind, sequence, slot, imageOrdinal]),
  [['switch', 6, 1, 2], ['rollback', 17, 1, 1]]);
  assert.throws(() => encodeFrame({
    kind: 'switch', sequence: 24, tick: 1n, pid: 1, slot: 1, imageOrdinal: 0,
  }), /无效事件/);
});

test('清单拒绝缺少切换声明、未知初始版本和无版本标识的多版本槽', () => {
  const base = structuredClone({
    schema: 1,
    caseId: 'manifest-check',
    station: 'bench',
    session: { pid: 1, boot: 'b', tickHz: 1000 },
    capture: { file: 'capture.bin', sha256: 'a'.repeat(64), first: 1, last: 1 },
    images: [
      { slot: 1, name: 'old', revision: 'v1', file: 'v1.elf', sha256: 'b'.repeat(64),
        buildId: '0011223344556677' },
      { slot: 1, name: 'new', revision: 'v2', file: 'v2.elf', sha256: 'c'.repeat(64),
        buildId: '8899aabbccddeeff' },
    ],
    versioning: { slot: 1, initialRevision: 'v1' },
    policy: { lookbackTicks: 10, recoveryTicks: 10, minSamples: 1 },
  });
  assert.doesNotThrow(() => parseManifest(base));
  assert.throws(() => parseManifest({ ...base, versioning: undefined }), /versioning/);
  assert.throws(() => parseManifest({ ...base, versioning: { slot: 1, initialRevision: 'v9' } }),
    /初始版本/);
  const withoutRevision = structuredClone(base);
  delete withoutRevision.images[1].revision;
  assert.throws(() => parseManifest(withoutRevision), /revision/);
  const fixed = structuredClone(base);
  fixed.images = [fixed.images[0]];
  delete fixed.versioning;
  delete fixed.images[0].revision;
  assert.doesNotThrow(() => parseManifest(fixed));
});
