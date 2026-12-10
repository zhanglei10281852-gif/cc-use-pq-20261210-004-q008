import { execFileSync } from 'node:child_process';
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { digest } from '../src/case/input.js';
import { parseElf } from '../src/images/elf.js';
import { encodeFrame } from '../src/wire/frame.js';

const source = fileURLToPath(new URL('./switch_controller.c', import.meta.url));
const GUEST_BIAS = 0x555555554000n;
const DEFAULT_PID = 7319;

function thermalSymbolAddress(executable) {
  const list = execFileSync('/usr/bin/readelf', ['--symbols', '--wide', executable],
    { encoding: 'utf8', timeout: 5000 });
  const match = /^\s*\d+:\s*([0-9a-f]+)\s+\d+\s+FUNC\s+(?:LOCAL|GLOBAL)\s+DEFAULT\s+\d+\s+thermal_guard$/m
    .exec(list);
  if (!match) {
    throw new Error('合成切换映像缺少 thermal_guard 符号');
  }
  return BigInt('0x' + match[1]);
}

export async function buildSwitchVersions(directory) {
  await mkdir(directory, { recursive: true });
  const versions = {};
  for (const revision of ['v1', 'v2']) {
    const macro = revision === 'v1' ? '1' : '2';
    const file = `controller-${revision}.elf`;
    const executable = join(directory, file);
    execFileSync('/usr/bin/gcc-12', [
      '-std=c11', '-Wall', '-Wextra', '-Werror', '-O0',
      '-fPIE', '-pie', `-DFW_REV=${macro}`,
      '-Wl,--build-id=sha1', source, '-o', executable,
    ], { timeout: 10000 });
    const notes = execFileSync('/usr/bin/readelf', ['-n', executable],
      { encoding: 'utf8', timeout: 5000 });
    const buildId = /Build ID: ([a-f0-9]+)/.exec(notes)?.[1];
    if (!buildId) {
      throw new Error('未从独立工具获得切换映像的 build-id');
    }
    const bytes = await readFile(executable);
    const elf = parseElf(bytes);
    const thermalAddress = thermalSymbolAddress(executable);
    const segment = elf.segments.find((candidate) =>
      thermalAddress >= candidate.address && thermalAddress < candidate.endAddress);
    if (!segment) {
      throw new Error(`${revision} 的 thermal_guard 不在可执行段内`);
    }
    const mapStart = GUEST_BIAS + segment.address;
    const mapEnd = GUEST_BIAS + segment.endAddress;
    const pc = GUEST_BIAS + thermalAddress;
    const fileOffset = segment.offset + (thermalAddress - segment.address);
    const looked = elf.lookup(fileOffset);
    if (looked.status !== 'resolved' || looked.symbol !== 'thermal_guard'
        || looked.address !== thermalAddress) {
      throw new Error(`${revision} 合成地址未能还原 thermal_guard`);
    }
    versions[revision] = {
      revision,
      file,
      executable,
      buildId,
      sha256: digest(bytes),
      thermalAddress,
      mapOffset: segment.offset,
      mapStart,
      mapEnd,
      pc,
      fileOffset,
    };
  }
  const [oldVersion, newVersion] = [versions.v1, versions.v2];
  if (oldVersion.pc !== newVersion.pc
      || oldVersion.mapStart !== newVersion.mapStart
      || oldVersion.mapEnd !== newVersion.mapEnd
      || oldVersion.mapOffset !== newVersion.mapOffset
      || oldVersion.thermalAddress !== newVersion.thermalAddress) {
    throw new Error('两个批准版本的同名函数必须落在同一运行地址');
  }
  if (oldVersion.buildId === newVersion.buildId || oldVersion.sha256 === newVersion.sha256) {
    throw new Error('两个批准版本的映像身份必须不同');
  }
  return versions;
}

// The synthetic timeline. Sequence numbers are the frame order and also the
// capture sequence space; every sequence is present (no capture gaps).
//
//   1-5   pre-switch thermal trip, proven old v1, verified recovery
//   6     approved switch record -> v2 (no process restart)
//   7-8   transition samples at the unchanged address while the only mapping
//         evidence is still the old generation and no corroborating remap for
//         v2 exists
//   9-10  transition thermal trip + recovery: version stays unprovable -> hold
//   11-12 old mapping removed and v2 mapping established at same address
//   13-16 stable new-version thermal trip, proven v2, verified recovery
//   17    approved rollback record -> v1
//   18-19 remap the same interval back to v1
//   20-23 post-rollback complete thermal shutdown, proven restored v1 + recovery
export function switchEvents(versions, pid = DEFAULT_PID) {
  const { mapStart, mapEnd, mapOffset, pc } = versions.v1;
  const event = (sequence, tick, fields) => ({
    sequence, tick: BigInt(tick), pid, ...fields,
  });
  const map = (sequence, tick) => event(sequence, tick, {
    kind: 'map', slot: 1, start: mapStart, end: mapEnd, offset: mapOffset,
  });
  const sample = (sequence, tick, channel = 1) => event(sequence, tick, {
    kind: 'sample', pc, channel,
  });
  return [
    map(1, 10),
    sample(2, 20),
    sample(3, 25),
    event(4, 30, { kind: 'trip', code: 1 }),
    event(5, 42, { kind: 'recovery', tripSequence: 4 }),
    event(6, 70, { kind: 'switch', slot: 1, imageOrdinal: 2 }),
    sample(7, 75),
    sample(8, 80),
    event(9, 85, { kind: 'trip', code: 1 }),
    event(10, 95, { kind: 'recovery', tripSequence: 9 }),
    event(11, 110, { kind: 'unmap', start: mapStart }),
    map(12, 112),
    sample(13, 118),
    sample(14, 123),
    event(15, 128, { kind: 'trip', code: 1 }),
    event(16, 140, { kind: 'recovery', tripSequence: 15 }),
    event(17, 170, { kind: 'rollback', slot: 1, imageOrdinal: 1 }),
    event(18, 172, { kind: 'unmap', start: mapStart }),
    map(19, 174),
    sample(20, 180),
    sample(21, 185),
    event(22, 190, { kind: 'trip', code: 1 }),
    event(23, 202, { kind: 'recovery', tripSequence: 22 }),
  ];
}

export async function writeSwitchBundle(directory, versions, overrides = {}) {
  await mkdir(directory, { recursive: true });
  const pid = overrides.pid ?? DEFAULT_PID;
  const events = switchEvents(versions, pid);
  const trace = Buffer.concat(events.map(encodeFrame));
  const manifest = {
    schema: 1,
    caseId: overrides.caseId ?? 'station-switch-008',
    station: overrides.station ?? 'plant-bench-line',
    session: {
      pid,
      boot: overrides.boot ?? 'switch-bench-01',
      tickHz: overrides.tickHz ?? 1000,
    },
    capture: {
      file: 'capture.bin',
      sha256: digest(trace),
      first: 1,
      last: events.length,
    },
    images: [
      {
        slot: 1,
        name: 'controller-old',
        revision: 'v1',
        file: versions.v1.file,
        sha256: versions.v1.sha256,
        buildId: versions.v1.buildId,
      },
      {
        slot: 1,
        name: 'controller-new',
        revision: 'v2',
        file: versions.v2.file,
        sha256: versions.v2.sha256,
        buildId: versions.v2.buildId,
      },
    ],
    versioning: { slot: 1, initialRevision: 'v1' },
    policy: overrides.policy ?? {
      lookbackTicks: 30,
      recoveryTicks: 40,
      minSamples: 2,
    },
  };
  await writeFile(join(directory, versions.v1.file), await readFile(versions.v1.executable));
  await writeFile(join(directory, versions.v2.file), await readFile(versions.v2.executable));
  await writeFile(join(directory, 'capture.bin'), trace);
  await writeFile(join(directory, 'manifest.json'), JSON.stringify(manifest, null, 2) + '\n');
  return { manifest, events, trace };
}

export async function buildSwitchBundle(directory, overrides = {}) {
  const versions = await buildSwitchVersions(join(directory, 'images'));
  const bundle = join(directory, 'bundle');
  const written = await writeSwitchBundle(bundle, versions, overrides);
  return {
    bundle,
    versions,
    ...written,
    address: {
      pc: versions.v1.pc.toString(16),
      mapStart: versions.v1.mapStart.toString(16),
      mapEnd: versions.v1.mapEnd.toString(16),
      mapOffset: versions.v1.mapOffset.toString(16),
    },
  };
}
