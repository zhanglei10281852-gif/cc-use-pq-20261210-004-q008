import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { buildController, nativeEvents, writeBundle } from './bundle.js';
import { buildSwitchVersions, writeSwitchBundle } from './switch.js';
import { analyzeBundle } from '../src/case/analysis.js';
import { detectVersionMisattribution } from '../src/case/version-recheck.js';

const projectRoot = fileURLToPath(new URL('..', import.meta.url));
const cliEntry = join(projectRoot, 'src', 'cli.js');

function cli(expectedStatus, ...args) {
  const result = spawnSync(process.execPath, [cliEntry, ...args], {
    encoding: 'utf8',
    timeout: 20000,
    cwd: projectRoot,
  });
  if (result.error) {
    throw result.error;
  }
  assert.equal(result.status, expectedStatus, result.stderr);
  return expectedStatus === 0 ? JSON.parse(result.stdout) : result.stderr;
}

const work = await mkdtemp(join(tmpdir(), 'charge-switch-rehearse-'));
try {
  const caseId = 'station-switch-008';
  const versions = await buildSwitchVersions(join(work, 'switch-images'));
  const bundle = join(work, 'switch-bundle');
  await writeSwitchBundle(bundle, versions, { caseId });
  const store = join(work, 'cases');
  const packet = join(work, 'switch-handover.json');

  // 正常接案：合成切换记录与两个已资格版本一起入库分析。
  const initial = cli(0, 'ingest', store, bundle);
  assert.equal(initial.caseId, caseId);
  assert.equal(initial.incidents.length, 4);
  assert.deepEqual(initial.incidents.map((item) => item.sequence), [4, 9, 15, 22]);
  assert.deepEqual(initial.incidents.map((item) => item.readiness),
    ['eligible', 'hold', 'eligible', 'eligible']);

  const inspected = cli(0, 'inspect', store, caseId);
  assert.equal(inspected.versioning.mode, 'switch');
  assert.deepEqual(inspected.versioning.transitions.map((record) => record.kind),
    ['switch', 'rollback']);

  // 过渡期停机的 accept 在办理入口即被拒绝，暂缓原因保留。
  const blocked = cli(1, 'decide', store, caseId, '0', 'sw-transition-try', '9',
    'maintenance-lead', 'accept', '地址显示没变，要求按新映像整份归给过渡期样本');
  assert.match(blocked, /只能暂缓/);
  assert.equal(cli(0, 'inspect', store, caseId).revision, 0);

  // 正常复核与移交：旧版证据接受、过渡暂缓、新版接受、回退恢复旧版接受。
  cli(0, 'decide', store, caseId, '0', 'sw-old', '4', 'maintenance-lead', 'accept',
    '切换前两次 thermal_guard 采样均由已批准 v1 映射证明');
  cli(0, 'decide', store, caseId, '1', 'sw-transition-hold', '9', 'maintenance-lead', 'hold',
    '切换记录后新映射证据缺失，同址同名函数版本无法证明，保留暂缓');
  cli(0, 'decide', store, caseId, '2', 'sw-new', '15', 'maintenance-lead', 'accept',
    '同址重新映射并与切换记录互证后，v2 函数证据充分');
  cli(0, 'decide', store, caseId, '3', 'sw-rollback', '22', 'maintenance-lead', 'accept',
    '回退记录后重新映射恢复 v1，回退后完整停机证据闭合');

  const exported = cli(0, 'export', store, caseId, packet);
  assert.equal(exported.accepted, 3);
  assert.equal(exported.held, 1);
  const verified = cli(0, 'verify', packet, exported.sha256);
  assert.deepEqual(verified, exported);

  // 收件人用切换及回退记录复验移交包。
  const audited = cli(0, 'audit', packet, bundle, exported.sha256);
  assert.equal(audited.replayedEvents, 23);
  const recheck = audited.versionRecheck;
  assert.equal(recheck.conclusion, 'version-attributions-consistent');
  assert.deepEqual(recheck.misattributions, []);
  assert.deepEqual(recheck.confirmations.map((item) =>
    [item.attribution, item.sampleSequence, item.revision]),
  [
    ['pre-switch-old-version', 2, 'v1'],
    ['pre-switch-old-version', 3, 'v1'],
    ['approved-new-version', 13, 'v2'],
    ['approved-new-version', 14, 'v2'],
    ['restored-old-version', 20, 'v1'],
    ['restored-old-version', 21, 'v1'],
  ]);
  const transitionCase = recheck.transitionCases[0];
  assert.equal(transitionCase.incidentSequence, 9);
  assert.deepEqual(transitionCase.reasons, ['insufficient-attribution', 'version-transition']);
  assert.deepEqual(transitionCase.observations.map((item) =>
    [item.sequence, item.provableRevision, item.candidates.map((c) => c.revision)]),
  [[7, null, ['v1', 'v2']], [8, null, ['v1', 'v2']]]);

  // 负向控制：一份把过渡期样本改判为整份新映像 v2 的结论必须被识别。
  const analysis = await analyzeBundle(bundle);
  const misattributed = structuredClone(analysis);
  const claimed = misattributed.incidents
    .find((incident) => incident.sequence === 9).versioning.observations[0];
  claimed.status = 'resolved';
  claimed.revision = 'v2';
  claimed.image = 'controller-new';
  claimed.buildId = versions.v2.buildId;
  claimed.imageHash = versions.v2.sha256;
  delete claimed.candidates;
  const findings = detectVersionMisattribution(misattributed, analysis);
  assert.equal(findings.length, 1);
  assert.equal(findings[0].reason, 'transition-sample-attributed-to-whole-image');
  assert.equal(findings[0].sequence, 7);

  // 同一案件库供不同来件反复使用：第二份切换来件与单映像固定版本旧采集并存可查。
  const secondBundle = join(work, 'second-bundle');
  await writeSwitchBundle(secondBundle, versions, {
    caseId: 'station-switch-second', station: 'second-bench-line', pid: 9001,
    boot: 'switch-bench-02',
  });
  const secondIngest = cli(0, 'ingest', store, secondBundle);
  assert.equal(secondIngest.caseId, 'station-switch-second');
  assert.equal(secondIngest.incidents.length, 4);

  const native = await buildController(join(work, 'native-image'));
  const legacyBundle = join(work, 'legacy-bundle');
  await writeBundle(legacyBundle, native, nativeEvents(native.executable),
    { caseId: 'station-legacy-fixed' });
  const legacyIngest = cli(0, 'ingest', store, legacyBundle);
  assert.equal(legacyIngest.incidents.length, 2);
  const legacyInspect = cli(0, 'inspect', store, 'station-legacy-fixed');
  assert.equal(legacyInspect.versioning, null);

  console.log(JSON.stringify({
    switchCase: {
      caseId,
      approvedRevisions: recheck.approvedRevisions.map((item) =>
        ({ ordinal: item.ordinal, revision: item.revision, name: item.name, buildId: item.buildId })),
      incidents: initial.incidents.map((incident) => ({
        sequence: incident.sequence,
        code: incident.code,
        outcome: incident.outcome,
        readiness: incident.readiness,
        reasons: incident.reasons,
        versionVerdict: incident.versioning?.verdict ?? null,
        revision: incident.versioning?.revision ?? null,
        phase: incident.versioning?.phase ?? null,
        functions: incident.evidence.map((point) => `${point.symbol}@${point.revision ?? 'fixed'}`),
      })),
    },
    transitionHold: {
      incidentSequence: transitionCase.incidentSequence,
      reasons: transitionCase.reasons,
      observations: transitionCase.observations,
    },
    handover: {
      ...exported,
      versionRecheck: {
        conclusion: recheck.conclusion,
        confirmations: recheck.confirmations,
        transitionCases: recheck.transitionCases,
        misattributions: recheck.misattributions,
      },
    },
    misattributionGuard: {
      detected: findings.length > 0,
      findings,
    },
    reuse: {
      cases: [caseId, 'station-switch-second', 'station-legacy-fixed'],
      legacyFixedVersioning: legacyInspect.versioning,
      secondCaseIncidents: secondIngest.incidents.length,
      legacyIncidents: legacyIngest.incidents.length,
    },
  }, null, 2));
} finally {
  await rm(work, { recursive: true, force: true });
}
