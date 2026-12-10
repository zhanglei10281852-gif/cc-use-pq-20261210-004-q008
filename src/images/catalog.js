import { createHash } from 'node:crypto';
import { boundedFile } from '../case/input.js';
import { parseElf } from './elf.js';

const MAX_ELF_BYTES = 16 * 1024 * 1024;
const MAX_TOTAL_BYTES = 64 * 1024 * 1024;

export class ImageCatalog {
  #entries = [];
  #byOrdinal = new Map();
  #bySlot = new Map();

  static async load(declarations, directory) {
    const entries = [];
    let total = 0;
    for (let index = 0; index < declarations.length; index += 1) {
      const declaration = declarations[index];
      const ordinal = index + 1;
      try {
        const bytes = await boundedFile(directory, declaration.file, MAX_ELF_BYTES);
        total += bytes.length;
        if (total > MAX_TOTAL_BYTES) {
          throw new Error('映像总字节数超限');
        }
        const sha256 = createHash('sha256').update(bytes).digest('hex');
        if (sha256 !== declaration.sha256) {
          throw new Error('映像 SHA-256 与声明不符');
        }
        const elf = parseElf(bytes);
        if (elf.buildId !== declaration.buildId) {
          throw new Error('映像 GNU build-id 与声明不符');
        }
        entries.push({ ordinal, declaration, elf, bytes });
      } catch (error) {
        throw new Error(`映像槽 ${declaration.slot}（声明序号 ${ordinal}）：${error.message}`,
          { cause: error });
      }
    }
    return new ImageCatalog(entries);
  }

  constructor(entries) {
    this.#entries = entries;
    for (const entry of entries) {
      this.#byOrdinal.set(entry.ordinal, entry);
      const list = this.#bySlot.get(entry.declaration.slot) ?? [];
      list.push(entry);
      this.#bySlot.set(entry.declaration.slot, list);
    }
  }

  entryByOrdinal(ordinal) {
    return this.#byOrdinal.get(ordinal) ?? null;
  }

  versionsForSlot(slot) {
    return this.#bySlot.get(slot) ?? [];
  }

  identify(slot, fileOffset) {
    const versions = this.versionsForSlot(slot);
    if (!versions.length) {
      return { status: 'image-missing' };
    }
    if (versions.length > 1) {
      // Multi-version slots must be bound by the version ledger; without a
      // binding the catalog refuses to guess which approved image is mapped.
      return { status: 'version-ambiguous', candidates: [] };
    }
    const { elf, declaration } = versions[0];
    return {
      ...elf.lookup(fileOffset),
      image: declaration.name,
      buildId: elf.buildId,
      imageHash: declaration.sha256,
      ...(declaration.revision === undefined ? {} : { revision: declaration.revision }),
    };
  }

  inventory() {
    return [...this.#entries]
      .sort((left, right) =>
        left.declaration.slot - right.declaration.slot || left.ordinal - right.ordinal)
      .map(({ declaration, elf }) => ({
        slot: declaration.slot,
        name: declaration.name,
        buildId: elf.buildId,
        sha256: declaration.sha256,
        type: elf.type,
        ...(declaration.revision === undefined ? {} : { revision: declaration.revision }),
      }));
  }
}
