const MAX_ACTIVE_MAPPINGS = 512;

function lowerBound(mappings, address) {
  let left = 0;
  let right = mappings.length;
  while (left < right) {
    const middle = (left + right) >>> 1;
    if (mappings[middle].start < address) {
      left = middle + 1;
    } else {
      right = middle;
    }
  }
  return left;
}

export const hex = (number) => '0x' + number.toString(16);

function versionRef(binding) {
  if (!binding) {
    return null;
  }
  return {
    ordinal: binding.ordinal,
    revision: binding.revision,
    image: binding.image,
    buildId: binding.buildId,
    imageHash: binding.imageHash,
    phase: binding.phase,
    transitionKind: binding.kind,
    transitionSequence: binding.transitionSequence,
    transitionTick: binding.transitionTick,
  };
}

export class AddressSpace {
  #catalog;
  #mappings = [];
  #gaps = 0;
  #peak = 0;
  #uncertainUnmaps = 0;
  #samples = Object.create(null);

  constructor(catalog) {
    this.#catalog = catalog;
  }

  cover(event, ledger = null) {
    if (event.kind === 'gap') {
      // An unobserved unmap can invalidate every earlier mapping.
      this.#mappings = [];
      this.#gaps++;
    } else if (event.kind === 'map') {
      this.#map(event, ledger);
    } else if (event.kind === 'unmap') {
      this.#unmap(event);
    }
  }

  #map(event, ledger) {
    const { start, end, offset, slot, sequence } = event;
    const position = lowerBound(this.#mappings, start);
    const prior = this.#mappings[position - 1];
    const next = this.#mappings[position];
    if (prior?.end > start || next?.start < end) {
      throw new Error(`映射区间相交，事件 ${sequence}`);
    }
    if (this.#mappings.length >= MAX_ACTIVE_MAPPINGS) {
      throw new Error(`活动映射数量超限，事件 ${sequence}`);
    }
    // Snapshot the approved epoch in force when this mapping evidence was
    // recorded. A later transition never retroactively rebinds this mapping.
    const versionBinding = ledger?.bindingForSlot(slot) ?? null;
    this.#mappings.splice(position, 0, {
      start, end, offset, slot, sequence, versionBinding,
    });
    this.#peak = Math.max(this.#peak, this.#mappings.length);
  }

  #unmap(event) {
    const position = lowerBound(this.#mappings, event.start);
    if (this.#mappings[position]?.start === event.start) {
      this.#mappings.splice(position, 1);
      return;
    }
    if (this.#gaps) {
      this.#uncertainUnmaps++;
      return;
    }
    throw new Error(`卸载事件 ${event.sequence} 未匹配活动映射`);
  }

  #candidate(entry, look) {
    return {
      ordinal: entry.ordinal,
      revision: entry.declaration.revision ?? null,
      image: entry.declaration.name,
      buildId: entry.elf.buildId,
      imageHash: entry.declaration.sha256,
      symbol: look.symbol,
      imageAddress: hex(look.address),
      displacement: hex(look.displacement),
    };
  }

  attribute(event, ledger = null) {
    const position = lowerBound(this.#mappings, event.pc);
    const exact = this.#mappings[position];
    const mapping = exact?.start === event.pc ? exact : this.#mappings[position - 1];
    const point = {
      sequence: event.sequence,
      tick: event.tick.toString(),
      channel: event.channel,
      pc: hex(event.pc),
    };
    if (!mapping || event.pc >= mapping.end) {
      const status = this.#gaps ? 'mapping-unproven' : 'unmapped';
      this.#count(status);
      return { ...point, status };
    }
    const fileOffset = event.pc - mapping.start + mapping.offset;
    const versions = this.#catalog.versionsForSlot(mapping.slot);
    if (versions.length <= 1) {
      const { address, displacement, ...identity } = this.#catalog.identify(mapping.slot, fileOffset);
      this.#count(identity.status);
      return {
        ...point,
        mapSequence: mapping.sequence,
        slot: mapping.slot,
        fileOffset: hex(fileOffset),
        ...identity,
        ...(address === undefined ? {} : { imageAddress: hex(address) }),
        ...(displacement === undefined ? {} : { displacement: hex(displacement) }),
      };
    }

    // Switchable slot: every qualified approved version is checked against the
    // same file offset. The observation is version-proven only when the mapping
    // generation's epoch agrees with the epoch current at the sample and that
    // exact image resolves the address. Otherwise the version stays unproven.
    const looks = versions.map((entry) => ({ entry, look: entry.elf.lookup(fileOffset) }));
    const resolved = looks.filter((item) => item.look.status === 'resolved');
    if (!resolved.length) {
      // No approved version locates a function at this offset; keep the
      // established non-attribution diagnosis instead of inventing candidates.
      const status = looks.some((item) => item.look.status === 'ambiguous-segment')
        ? 'ambiguous-segment'
        : 'symbol-missing';
      this.#count(status);
      return { ...point, mapSequence: mapping.sequence, slot: mapping.slot,
        fileOffset: hex(fileOffset), status };
    }
    const current = ledger?.bindingForSlot(mapping.slot) ?? null;
    const mapped = mapping.versionBinding;
    const boundOrdinal = mapped?.ordinal ?? current?.ordinal ?? null;
    const bound = versions.find((entry) => entry.ordinal === boundOrdinal) ?? null;
    const boundLook = bound ? bound.elf.lookup(fileOffset) : null;
    const corroborated = Boolean(bound && boundLook?.status === 'resolved'
      && mapped && current && mapped.ordinal === current.ordinal);

    if (corroborated) {
      const { address, displacement, symbol } = boundLook;
      this.#count('resolved');
      return {
        ...point,
        mapSequence: mapping.sequence,
        slot: mapping.slot,
        fileOffset: hex(fileOffset),
        status: 'resolved',
        image: bound.declaration.name,
        buildId: bound.elf.buildId,
        imageHash: bound.declaration.sha256,
        symbol,
        imageAddress: hex(address),
        displacement: hex(displacement),
        revision: bound.declaration.revision,
        versionPhase: current.phase,
      };
    }

    this.#count('version-ambiguous');
    const candidates = resolved.map(({ entry, look }) => this.#candidate(entry, look));
    const sharedSymbol = candidates.length > 0 && candidates.every((candidate) =>
      candidate.symbol === candidates[0].symbol) ? candidates[0].symbol : undefined;
    const sharedAddress = candidates.length > 0 && candidates.every((candidate) =>
      candidate.imageAddress === candidates[0].imageAddress) ? candidates[0].imageAddress : undefined;
    const sharedDisplacement = candidates.length > 0 && candidates.every((candidate) =>
      candidate.displacement === candidates[0].displacement) ? candidates[0].displacement : undefined;
    return {
      ...point,
      mapSequence: mapping.sequence,
      slot: mapping.slot,
      fileOffset: hex(fileOffset),
      status: 'version-ambiguous',
      ...(sharedSymbol === undefined ? {} : { symbol: sharedSymbol }),
      ...(sharedAddress === undefined ? {} : { imageAddress: sharedAddress }),
      ...(sharedDisplacement === undefined ? {} : { displacement: sharedDisplacement }),
      versionState: 'transition-unproven',
      mappingVersion: versionRef(mapped),
      epochVersion: versionRef(current),
      candidates,
    };
  }

  #count(status) {
    this.#samples[status] = (this.#samples[status] ?? 0) + 1;
  }

  diagnostics() {
    return {
      peakActiveMappings: this.#peak,
      coverageResets: this.#gaps,
      uncertainUnmaps: this.#uncertainUnmaps,
      sampleStatuses: { ...this.#samples },
    };
  }
}
