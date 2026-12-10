// Tracks the approved firmware epoch of a switchable slot while the capture is
// replayed in sequence order. A transition frame names an image declaration by
// its one-based ordinal in manifest.images; the ledger never infers a version
// from an address alone.

function bindingFromEntry(entry, phase, transition = null) {
  return {
    ordinal: entry.ordinal,
    revision: entry.declaration.revision ?? null,
    image: entry.declaration.name,
    buildId: entry.elf.buildId,
    imageHash: entry.declaration.sha256,
    phase,
    transitionSequence: transition?.sequence ?? null,
    transitionTick: transition ? transition.tick.toString() : null,
    kind: transition?.kind ?? 'initial',
  };
}

export class VersionLedger {
  #catalog;
  #declaration;
  #initial = new Map();
  #current = new Map();
  #transitions = [];

  constructor(catalog, versioningDeclaration) {
    this.#catalog = catalog;
    this.#declaration = versioningDeclaration ?? null;
    if (this.#declaration) {
      const { slot, initialRevision } = this.#declaration;
      const target = this.#catalog.versionsForSlot(slot)
        .find((entry) => entry.declaration.revision === initialRevision);
      if (!target) {
        throw new Error(`版本切换初始版本 ${initialRevision} 未对应槽 ${slot} 的已批准映像`);
      }
      const binding = bindingFromEntry(target, 'initial');
      this.#initial.set(slot, binding);
      this.#current.set(slot, binding);
    }
  }

  get activeSlot() {
    return this.#declaration?.slot ?? null;
  }

  cover(event) {
    if (!this.#declaration) {
      throw new Error(`事件 ${event.sequence} 包含切换或回退记录，但采集未声明版本切换`);
    }
    if (event.slot !== this.#declaration.slot) {
      throw new Error(`版本记录事件 ${event.sequence} 的槽 ${event.slot} 与声明切换槽 ${this.#declaration.slot} 不符`);
    }
    const target = this.#catalog.entryByOrdinal(event.imageOrdinal);
    if (!target || target.declaration.slot !== event.slot) {
      throw new Error(`版本记录事件 ${event.sequence} 引用的映像声明序号 ${event.imageOrdinal} 不属于槽 ${event.slot}`);
    }
    if (!target.declaration.revision) {
      throw new Error(`版本记录事件 ${event.sequence} 引用的映像缺少版本标识`);
    }
    const record = {
      sequence: event.sequence,
      tick: event.tick.toString(),
      kind: event.kind,
      slot: event.slot,
      imageOrdinal: event.imageOrdinal,
      revision: target.declaration.revision,
      image: target.declaration.name,
      buildId: target.elf.buildId,
      imageHash: target.declaration.sha256,
    };
    this.#transitions.push(record);
    this.#current.set(event.slot, bindingFromEntry(target, event.kind, record));
  }

  bindingForSlot(slot) {
    return this.#current.get(slot) ?? this.#initial.get(slot) ?? null;
  }

  report() {
    const slot = this.#declaration?.slot;
    if (slot === undefined || slot === null) {
      return null;
    }
    const revisions = this.#catalog.versionsForSlot(slot).map((entry) => ({
      ordinal: entry.ordinal,
      slot: entry.declaration.slot,
      revision: entry.declaration.revision,
      name: entry.declaration.name,
      buildId: entry.elf.buildId,
      sha256: entry.declaration.sha256,
      type: entry.elf.type,
    }));
    return {
      mode: 'switch',
      slot,
      initialRevision: this.#declaration.initialRevision,
      revisions,
      transitions: this.#transitions.filter((record) => record.slot === slot),
    };
  }
}
