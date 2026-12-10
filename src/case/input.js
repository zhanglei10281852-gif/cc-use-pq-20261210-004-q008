import { createHash } from 'node:crypto';
import { constants } from 'node:fs';
import { open, lstat, realpath } from 'node:fs/promises';
import { join } from 'node:path';

const MANIFEST_LIMIT = 96 * 1024;
const SAFE_FILE = /^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,95}$/;
const SAFE_ID = /^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$/;
const REVISION = /^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$/;
const SHA256 = /^[0-9a-f]{64}$/;
const BUILD_ID = /^(?:[0-9a-f]{2}){4,64}$/;
const UTF8 = new TextDecoder('utf-8', { fatal: true });

export const digest = (bytes) => createHash('sha256').update(bytes).digest('hex');

export function fields(object, names, context) {
  if (!object || typeof object !== 'object' || Array.isArray(object)) {
    throw new Error(`${context} 必须为对象`);
  }
  const keys = Object.keys(object);
  if (keys.length !== names.length || names.some((key) => !Object.hasOwn(object, key))) {
    throw new Error(`${context} 字段与协议不一致`);
  }
}

// Presence-only check for protocols that gain optional sections while keeping
// the exact required contract.
export function requiredFields(object, names, context) {
  if (!object || typeof object !== 'object' || Array.isArray(object)) {
    throw new Error(`${context} 必须为对象`);
  }
  for (const key of names) {
    if (!Object.hasOwn(object, key)) {
      throw new Error(`${context} 缺少字段 ${key}`);
    }
  }
}

export function identifier(value, context) {
  if (typeof value !== 'string' || !SAFE_ID.test(value)) {
    throw new Error(`${context} 标识无效`);
  }
  return value;
}

function filename(value, context) {
  if (typeof value !== 'string' || !SAFE_FILE.test(value) || value.endsWith('.')
      || /^(?:con|prn|aux|nul|com[0-9]|lpt[0-9])(?:\.|$)/i.test(value)) {
    throw new Error(`${context} 必须为包内普通文件名`);
  }
  return value;
}

function integer(value, minimum, maximum, context) {
  if (!Number.isSafeInteger(value) || value < minimum || value > maximum) {
    throw new Error(`${context} 超出允许的整数范围`);
  }
  return value;
}

function matchingText(value, pattern, context) {
  if (typeof value !== 'string' || !pattern.test(value)) {
    throw new Error(`${context} 格式无效`);
  }
  return value;
}

export async function localFile(directory, name, limit) {
  const path = join(directory, filename(name, '输入'));
  const info = await lstat(path);
  if (!info.isFile() || info.size > limit) {
    throw new Error(`${name} 不是限额内的普通文件`);
  }
  return path;
}

export async function boundedFile(directory, name, limit) {
  const path = await localFile(directory, name, limit);
  const handle = await open(path, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0));
  try {
    const stat = await handle.stat();
    if (!stat.isFile() || stat.size > limit) {
      throw new Error(`${name} 在读取时已超限或不再是普通文件`);
    }
    const data = Buffer.alloc(stat.size);
    let used = 0;
    while (used < data.length) {
      const result = await handle.read(data, used, data.length - used);
      if (!result.bytesRead) {
        throw new Error(`${name} 在读取时被截短`);
      }
      used += result.bytesRead;
    }
    if ((await handle.read(Buffer.alloc(1), 0, 1)).bytesRead) {
      throw new Error(`${name} 在读取时增长`);
    }
    return data;
  } finally {
    await handle.close();
  }
}

export function jsonBytes(bytes, context) {
  try {
    return JSON.parse(UTF8.decode(bytes));
  } catch (error) {
    throw new Error(`${context} 必须为 UTF-8 JSON`, { cause: error });
  }
}

export function parseManifest(value) {
  const topLevel = ['schema', 'caseId', 'station', 'session', 'capture', 'images', 'policy'];
  requiredFields(value, topLevel, '采集声明');
  if (Object.keys(value).some((key) => !topLevel.includes(key) && key !== 'versioning')) {
    throw new Error('采集声明字段与协议不一致');
  }
  if (value.schema !== 1) {
    throw new Error('不支持的采集声明版本');
  }
  identifier(value.caseId, '案件');
  identifier(value.station, '站点');
  const { session, capture, images, policy } = value;
  fields(session, ['pid', 'boot', 'tickHz'], '运行会话');
  integer(session.pid, 1, 0xffffffff, '运行进程号');
  identifier(session.boot, '启动批次');
  integer(session.tickHz, 1, 1_000_000_000, '时钟频率');
  fields(capture, ['file', 'sha256', 'first', 'last'], '文件声明');
  filename(capture.file, '运行轨迹');
  matchingText(capture.sha256, SHA256, '采集摘要');
  integer(capture.first, 1, 0xffffffff, '采集起序');
  integer(capture.last, capture.first, 0xffffffff, '采集终序');
  fields(policy, ['lookbackTicks', 'recoveryTicks', 'minSamples'], '保护规则');
  integer(policy.lookbackTicks, 1, 0xffffffff, '取证前窗');
  integer(policy.recoveryTicks, 1, 0xffffffff, '恢复时限');
  integer(policy.minSamples, 1, 16, '最低证据数');
  if (!Array.isArray(images) || images.length > 32) {
    throw new Error('映像声明最多允许 32 项');
  }
  const slotCounts = new Map();
  const imageIdentities = new Set();
  const files = new Set(['manifest.json', capture.file.toLowerCase()]);
  if (files.size !== 2) {
    throw new Error('采集文件与声明文件不能同名');
  }
  for (const image of images) {
    requiredFields(image, ['slot', 'name', 'file', 'sha256', 'buildId'], '映像声明');
    if (Object.keys(image).some((key) =>
      !['slot', 'name', 'file', 'sha256', 'buildId', 'revision'].includes(key))) {
      throw new Error('映像声明字段与协议不一致');
    }
    integer(image.slot, 1, 0xffff, '映像槽');
    identifier(image.name, '映像名称');
    filename(image.file, '映像文件');
    matchingText(image.sha256, SHA256, '映像摘要');
    matchingText(image.buildId, BUILD_ID, 'GNU build-id');
    if (image.revision !== undefined) {
      matchingText(image.revision, REVISION, '映像版本标识');
    }
    const key = image.file.toLowerCase();
    const identity = `${image.slot}\u0000${image.sha256}`;
    if (imageIdentities.has(identity) || files.has(key)) {
      throw new Error('映像版本身份或文件名重复');
    }
    imageIdentities.add(identity);
    files.add(key);
    slotCounts.set(image.slot, (slotCounts.get(image.slot) ?? 0) + 1);
  }
  const multiVersionSlots = [...slotCounts.entries()].filter(([, count]) => count > 1)
    .map(([slot]) => slot);
  if (multiVersionSlots.length) {
    if (!value.versioning) {
      throw new Error('同一映像槽声明多个已批准版本时必须提供 versioning 切换声明');
    }
    const versioning = value.versioning;
    fields(versioning, ['slot', 'initialRevision'], '版本切换声明');
    integer(versioning.slot, 1, 0xffff, '版本切换槽');
    matchingText(versioning.initialRevision, REVISION, '初始版本标识');
    if (!multiVersionSlots.includes(versioning.slot)) {
      throw new Error('版本切换声明的槽位没有多个已批准映像');
    }
    const slotImages = images.filter((image) => image.slot === versioning.slot);
    if (slotImages.some((image) => !image.revision)) {
      throw new Error('多版本槽位的每个映像都必须声明 revision');
    }
    if (!slotImages.some((image) => image.revision === versioning.initialRevision)) {
      throw new Error('版本切换的初始版本未对应已批准映像');
    }
    for (const slot of multiVersionSlots) {
      if (slot !== versioning.slot) {
        throw new Error('单案只支持一个可切换映像槽的版本切换记录');
      }
    }
  } else if (value.versioning !== undefined) {
    throw new Error('versioning 声明要求同一槽位存在多个已批准映像');
  }
  return value;
}

export async function readManifest(path) {
  const directory = await realpath(path);
  const bytes = await boundedFile(directory, 'manifest.json', MANIFEST_LIMIT);
  const manifest = parseManifest(jsonBytes(bytes, '采集声明'));
  return { directory, manifest, manifestHash: digest(bytes) };
}
