import { fields, identifier } from './input.js';

const HASH = /^[a-f0-9]{64}$/;
const HEX = /^0x(?:0|[1-9a-f][a-f0-9]*)$/;
const TICK = /^(?:0|[1-9]\d{0,19})$/;
const REVISION = /^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$/;
const UINT32 = 0xffffffff;
const CHANNELS = new Map([
  ['over-temperature', 'thermal'],
  ['over-current', 'power'],
  ['isolation-fault', 'insulation'],
]);
const WIRE_CHANNELS = new Map([['thermal', 1], ['power', 2], ['insulation', 3]]);
const PHASES = new Set(['initial', 'switch', 'rollback']);

function assert(condition, context) {
  if (!condition) {
    throw new Error(`案件分析约束失败：${context}`);
  }
}

function whole(value, low, high) {
  return Number.isSafeInteger(value) && value >= low && value <= high;
}

function tick(value) {
  assert(typeof value === 'string' && TICK.test(value), '运行时间刻度');
  return BigInt(value);
}

function validateCoverage(coverage) {
  fields(coverage, ['sha256', 'bytes', 'first', 'last', 'events', 'retransmissions', 'missing', 'intervals'],
    '采集覆盖');
  const { sha256, bytes, first, last, events, retransmissions, missing, intervals } = coverage;
  assert(HASH.test(sha256) && whole(bytes, 0, 64 * 1024 * 1024), '采集身份与字节范围');
  assert(whole(first, 1, UINT32) && whole(last, first, UINT32), '采集声明范围');
  assert(whole(events, 0, 400_000) && whole(retransmissions, 0, 400_000 - events), '帧数量');
  const total = last - first + 1;
  assert(whole(missing, 0, total) && events + missing === total, '采集覆盖数量');
  assert(whole(intervals, 0, missing) && Boolean(intervals) === Boolean(missing), '缺口区间数量');
}

function validateImages(images) {
  assert(Array.isArray(images) && images.length <= 32, '映像索引');
  const byIdentity = new Map();
  const bySlot = new Map();
  let previousSlot = 0;
  for (const image of images) {
    const allowed = ['slot', 'name', 'buildId', 'sha256', 'type', 'revision'];
    assert(image && typeof image === 'object' && !Array.isArray(image), '映像索引项');
    assert(Object.keys(image).every((key) => allowed.includes(key))
      && ['slot', 'name', 'buildId', 'sha256', 'type'].every((key) => Object.hasOwn(image, key)),
      '映像身份字段');
    assert(whole(image.slot, previousSlot, 0xffff), '映像位置或摘要');
    assert(HASH.test(image.sha256), '映像摘要');
    assert(/^(?:[0-9a-f]{2}){4,64}$/.test(image.buildId)
      && ['ET_DYN', 'ET_EXEC'].includes(image.type), '映像格式');
    identifier(image.name, '映像名称');
    if (image.revision !== undefined) {
      assert(typeof image.revision === 'string' && REVISION.test(image.revision), '映像版本标识');
    }
    previousSlot = image.slot;
    const identity = `${image.slot}\u0000${image.sha256}`;
    assert(!byIdentity.has(identity), '同一槽位版本身份重复');
    byIdentity.set(identity, image);
    const list = bySlot.get(image.slot) ?? [];
    list.push(image);
    bySlot.set(image.slot, list);
  }
  return { byIdentity, bySlot };
}

function validateGap(gap, coverage) {
  if (gap === null) {
    return;
  }
  fields(gap, ['first', 'last', 'before', 'after'], '事件缺口');
  assert(coverage.missing > 0
    && whole(gap.first, coverage.first, coverage.last)
    && whole(gap.last, gap.first, coverage.last)
    && gap.last - gap.first + 1 <= coverage.missing, '缺口序号范围');
  const before = gap.before === null ? null : tick(gap.before);
  const after = gap.after === null ? null : tick(gap.after);
  assert(before === null || after === null || before <= after, '缺口时钟次序');
}

function validateCandidate(candidate) {
  fields(candidate, ['ordinal', 'revision', 'image', 'buildId', 'imageHash', 'symbol',
    'imageAddress', 'displacement'], '版本候选映像');
  assert(whole(candidate.ordinal, 1, 32), '候选声明序号');
  assert(typeof candidate.revision === 'string' && REVISION.test(candidate.revision), '候选版本标识');
  identifier(candidate.image, '候选映像名称');
  assert(/^(?:[0-9a-f]{2}){4,64}$/.test(candidate.buildId) && HASH.test(candidate.imageHash),
    '候选映像身份');
  assert(typeof candidate.symbol === 'string' && candidate.symbol.length > 0, '候选函数身份');
  assert(HEX.test(candidate.imageAddress) && HEX.test(candidate.displacement), '候选地址');
}

function validateAmbiguousObservation(point, incident, coverage, bySlot) {
  const required = ['sequence', 'tick', 'channel', 'pc', 'mapSequence', 'slot', 'fileOffset',
    'status', 'versionState', 'mappingVersion', 'epochVersion', 'candidates'];
  const optional = ['symbol', 'imageAddress', 'displacement'];
  assert(point && typeof point === 'object' && !Array.isArray(point), '过渡取证点');
  assert(Object.keys(point).every((key) => [...required, ...optional].includes(key))
    && required.every((key) => Object.hasOwn(point, key)), '过渡取证点字段');
  assert(point.status === 'version-ambiguous' && point.versionState === 'transition-unproven',
    '过渡归属状态');
  const time = tick(point.tick);
  assert(whole(point.sequence, coverage.first, incident.sequence - 1)
    && whole(point.mapSequence, coverage.first, point.sequence - 1)
    && time <= tick(incident.tick) && time >= tick(incident.windowStart),
    '过渡观察位置和先后');
  assert(point.channel === WIRE_CHANNELS.get(incident.channel), '过渡观察通道');
  assert(HEX.test(point.pc) && HEX.test(point.fileOffset), '过渡观察地址');
  if (point.imageAddress !== undefined) {
    assert(HEX.test(point.imageAddress) && HEX.test(point.displacement), '过渡观察函数地址');
  }
  const slotImages = bySlot.get(point.slot) ?? [];
  assert(slotImages.length >= 2 && point.candidates.length >= 1, '多版本候选数量');
  const revisions = new Set();
  for (const candidate of point.candidates) {
    validateCandidate(candidate);
    assert(slotImages.some((image) => image.sha256 === candidate.imageHash
      && image.buildId === candidate.buildId && image.name === candidate.image
      && image.revision === candidate.revision), '候选必须来自已资格映像');
    assert(!revisions.has(candidate.revision), '候选版本不得重复');
    revisions.add(candidate.revision);
  }
  for (const ref of [point.mappingVersion, point.epochVersion]) {
    assert(ref && typeof ref === 'object', '版本时段引用');
    fields(ref, ['ordinal', 'revision', 'image', 'buildId', 'imageHash', 'phase',
      'transitionKind', 'transitionSequence', 'transitionTick'], '版本时段引用');
    assert(PHASES.has(ref.phase), '版本阶段');
    assert(slotImages.some((image) => image.sha256 === ref.imageHash
      && image.buildId === ref.buildId && image.revision === ref.revision), '时段映像资格');
    if (ref.phase === 'initial') {
      assert(ref.transitionKind === 'initial' && ref.transitionSequence === null
        && ref.transitionTick === null, '初始时段无切换记录');
    } else {
      assert(['switch', 'rollback'].includes(ref.transitionKind)
        && whole(ref.transitionSequence, coverage.first, incident.sequence - 1)
        && typeof ref.transitionTick === 'string', '切换或回退记录次序');
    }
  }
}

function validateVersioning(versioning, incident, coverage, bySlot) {
  if (versioning === null || versioning === undefined) {
    return null;
  }
  assert(versioning && typeof versioning === 'object' && !Array.isArray(versioning), '版本归属');
  if (incident) {
    assert(['mode', 'slot', 'verdict', 'observations'].every((key) => Object.hasOwn(versioning, key)),
      '停机版本归属字段');
  } else {
    assert(['mode', 'slot', 'initialRevision', 'revisions', 'transitions']
      .every((key) => Object.hasOwn(versioning, key)), '案件版本切换报告字段');
  }
  assert(versioning.mode === 'switch' && whole(versioning.slot, 1, 0xffff), '切换模式与槽位');
  const slotImages = bySlot.get(versioning.slot) ?? [];
  assert(slotImages.length >= 2, '切换槽位具有多个已批准版本');
  if (incident) {
    assert(['proven', 'transition-ambiguous'].includes(versioning.verdict), '停机版本结论');
    if (versioning.verdict === 'transition-ambiguous') {
      assert(Object.keys(versioning).length === 4
        && Array.isArray(versioning.observations) && versioning.observations.length > 0,
        '过渡观察不能为空');
      for (const point of versioning.observations) {
        validateAmbiguousObservation(point, incident, coverage, bySlot);
      }
    } else {
      const provenKeys = ['mode', 'slot', 'verdict', 'phase', 'revision', 'image',
        'buildId', 'imageHash', 'observations'];
      assert(Object.keys(versioning).every((key) => provenKeys.includes(key))
        && ['phase', 'revision', 'image', 'buildId', 'imageHash'].every((key) => Object.hasOwn(versioning, key)),
        '已证明版本归属字段');
      assert(PHASES.has(versioning.phase) && REVISION.test(versioning.revision), '版本阶段与标识');
      assert(slotImages.some((image) => image.revision === versioning.revision
        && image.name === versioning.image && image.buildId === versioning.buildId
        && image.sha256 === versioning.imageHash), '停机版本与映像资格一致');
      assert(Array.isArray(versioning.observations) && versioning.observations.length === 0,
        '已证明归属不携带过渡观察');
    }
    return versioning;
  }
  assert(REVISION.test(versioning.initialRevision), '初始版本标识');
  assert(Array.isArray(versioning.revisions) && versioning.revisions.length === slotImages.length,
    '批准版本清单');
  for (const revision of versioning.revisions) {
    fields(revision, ['ordinal', 'slot', 'revision', 'name', 'buildId', 'sha256', 'type'],
      '批准版本');
    assert(whole(revision.ordinal, 1, 32) && revision.slot === versioning.slot
      && REVISION.test(revision.revision), '批准版本位置');
    assert(HASH.test(revision.sha256)
      && /^(?:[0-9a-f]{2}){4,64}$/.test(revision.buildId)
      && ['ET_DYN', 'ET_EXEC'].includes(revision.type), '批准版本身份');
    assert(slotImages.some((image, index) => image.sha256 === revision.sha256
      && image.buildId === revision.buildId && image.revision === revision.revision
      && revision.ordinal === bySlot.get(versioning.slot).indexOf(image) + 1),
    '批准版本与映像声明次序一致');
  }
  assert(versioning.revisions.some((revision) => revision.revision === versioning.initialRevision),
    '初始版本在批准清单中');
  assert(Array.isArray(versioning.transitions) && versioning.transitions.length <= 32,
    '切换回退记录数量');
  let previousSequence = 0;
  for (const record of versioning.transitions) {
    fields(record, ['sequence', 'tick', 'kind', 'slot', 'imageOrdinal', 'revision', 'image',
      'buildId', 'imageHash'], '切换回退记录');
    assert(['switch', 'rollback'].includes(record.kind), '切换记录类型');
    assert(whole(record.sequence, previousSequence + 1, coverage.last)
      && record.slot === versioning.slot, '切换记录序号次序');
    assert(tick(record.tick) >= 0n, '切换记录时钟');
    assert(whole(record.imageOrdinal, 1, versioning.revisions.length), '切换目标声明序号');
    const target = versioning.revisions[record.imageOrdinal - 1];
    assert(target.revision === record.revision && target.name === record.image
      && target.buildId === record.buildId && target.sha256 === record.imageHash,
    '切换记录目标版本身份');
    previousSequence = record.sequence;
  }
  return versioning;
}

function validateEvidence(points, incident, coverage, bySlot) {
  let previousSequence = coverage.first - 1;
  let previousTick = tick(incident.windowStart);
  for (const point of points) {
    const baseKeys = ['sequence', 'tick', 'channel', 'pc', 'mapSequence', 'slot', 'fileOffset',
      'status', 'image', 'buildId', 'imageHash', 'symbol', 'imageAddress', 'displacement'];
    assert(point && typeof point === 'object' && !Array.isArray(point), '函数取证点');
    assert(Object.keys(point).every((key) => baseKeys.includes(key)
      || ['revision', 'versionPhase'].includes(key))
      && baseKeys.every((key) => Object.hasOwn(point, key)), '函数取证点字段');
    const time = tick(point.tick);
    assert(whole(point.sequence, previousSequence + 1, incident.sequence - 1)
      && whole(point.mapSequence, coverage.first, point.sequence - 1)
      && time >= previousTick && time <= tick(incident.tick), '取证位置和活动映射先后');
    assert(point.status === 'resolved' && point.channel === WIRE_CHANNELS.get(incident.channel)
      && typeof point.symbol === 'string' && point.symbol.length > 0, '保护通道和函数身份');
    const slotImages = bySlot.get(point.slot) ?? [];
    const image = slotImages.find((item) => item.name === point.image
      && item.buildId === point.buildId && item.sha256 === point.imageHash);
    assert(image, '取证点映像身份');
    if (point.revision !== undefined) {
      assert(slotImages.length >= 2 && image.revision === point.revision
        && PHASES.has(point.versionPhase), '取证点版本归属');
    } else {
      assert(slotImages.length === 1 && point.versionPhase === undefined, '固定版本取证点');
    }
    for (const address of [point.pc, point.fileOffset, point.imageAddress, point.displacement]) {
      assert(typeof address === 'string' && address.length <= 18 && HEX.test(address), '取证地址');
    }
    previousSequence = point.sequence;
    previousTick = time;
  }
}

function validateIncident(incident, coverage, policy, bySlot, prior) {
  const required = ['sequence', 'tick', 'code', 'channel', 'windowStart', 'recoveryDeadline',
    'evidence', 'lookbackGap', 'recoveryGap', 'recovery', 'outcome', 'readiness', 'reasons'];
  assert(incident && typeof incident === 'object' && !Array.isArray(incident), '停机结论');
  assert(Object.keys(incident).every((key) => required.includes(key) || key === 'versioning')
    && required.every((key) => Object.hasOwn(incident, key)), '停机结论字段');
  assert(whole(incident.sequence, (prior?.sequence ?? coverage.first - 1) + 1, coverage.last)
    && CHANNELS.get(incident.code) === incident.channel && CHANNELS.has(incident.code),
  '停机序号与类型');
  const arrival = tick(incident.tick);
  const lower = BigInt(policy.lookbackTicks);
  const deadline = tick(incident.recoveryDeadline);
  assert((!prior || arrival >= tick(prior.tick))
    && deadline === arrival + BigInt(policy.recoveryTicks)
    && tick(incident.windowStart) === (arrival > lower ? arrival - lower : 0n),
  '停机业务窗口');
  assert(Array.isArray(incident.evidence) && incident.evidence.length <= policy.minSamples, '取证点数量');
  validateEvidence(incident.evidence, incident, coverage, bySlot);
  validateGap(incident.lookbackGap, coverage);
  validateGap(incident.recoveryGap, coverage);
  assert(!incident.lookbackGap || incident.lookbackGap.last < incident.sequence, '前窗缺口次序');
  assert(!incident.recoveryGap || incident.recoveryGap.first > incident.sequence, '恢复缺口次序');
  if (incident.versioning !== undefined) {
    validateVersioning(incident.versioning, incident, coverage, bySlot);
  }

  const reasons = [];
  if (incident.evidence.length < policy.minSamples) reasons.push('insufficient-attribution');
  if (incident.lookbackGap) reasons.push('lookback-gap');
  if (incident.recoveryGap) reasons.push('recovery-gap');
  if (incident.versioning?.verdict === 'transition-ambiguous') reasons.push('version-transition');
  if (incident.outcome === 'verified-event') {
    fields(incident.recovery, ['sequence', 'tick', 'durationTicks'], '恢复证据');
    const recoveryTick = tick(incident.recovery.tick);
    assert(whole(incident.recovery.sequence, incident.sequence + 1, coverage.last)
      && recoveryTick >= arrival && recoveryTick <= deadline
      && tick(incident.recovery.durationTicks) === recoveryTick - arrival, '恢复证据时限');
  } else {
    assert(['timed-out', 'superseded', 'open-at-end'].includes(incident.outcome)
      && incident.recovery === null, '停机收束状态');
    reasons.push(incident.outcome);
  }
  assert(Array.isArray(incident.reasons) && reasons.length === incident.reasons.length
    && reasons.every((reason, index) => reason === incident.reasons[index])
    && incident.readiness === (reasons.length ? 'hold' : 'eligible'), '案件复核资格与原因');
}

export function validateAnalysis(analysis) {
  const required = ['schema', 'caseId', 'station', 'session', 'manifestHash', 'policy',
    'coverage', 'images', 'diagnostics', 'incidents'];
  assert(analysis && typeof analysis === 'object' && !Array.isArray(analysis), '案件分析');
  assert(Object.keys(analysis).every((key) => required.includes(key) || key === 'versioning')
    && required.every((key) => Object.hasOwn(analysis, key)), '案件分析字段');
  assert(analysis.schema === 1 && HASH.test(analysis.manifestHash), '版本和声明摘要');
  identifier(analysis.caseId, '案件');
  identifier(analysis.station, '站点');
  const { session, policy, coverage, images, incidents } = analysis;
  fields(session, ['pid', 'boot', 'tickHz'], '案件会话');
  identifier(session.boot, '启动批次');
  assert(whole(session.pid, 1, UINT32) && whole(session.tickHz, 1, 1_000_000_000), '进程与时钟频率');
  fields(policy, ['lookbackTicks', 'recoveryTicks', 'minSamples'], '保护规则');
  assert(whole(policy.lookbackTicks, 1, UINT32) && whole(policy.recoveryTicks, 1, UINT32)
    && whole(policy.minSamples, 1, 16), '保护规则范围');
  validateCoverage(coverage);
  const { bySlot } = validateImages(images);
  if (analysis.versioning !== null && analysis.versioning !== undefined) {
    validateVersioning(analysis.versioning, null, coverage, bySlot);
  } else {
    assert(images.every((image) => image.revision === undefined)
      && [...bySlot.values()].every((list) => list.length === 1), '固定版本映像索引');
  }
  assert(Array.isArray(incidents) && incidents.length <= Math.min(1024, coverage.events), '停机数量');
  for (const [index, incident] of incidents.entries()) {
    validateIncident(incident, coverage, policy, bySlot, incidents[index - 1]);
  }
}
