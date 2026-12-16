import { describe, expect, it } from 'vitest';

import { hetznerOnlyNames, unservedHostnames } from './hetznerOnly';

describe('hetznerOnlyNames', () => {
  it('names a declared A record by its fully qualified name, and the apex by the zone', () => {
    expect(
      hetznerOnlyNames({
        zone: 'example.test',
        hetzner_only: [
          { name: 'start', type: 'A' },
          { name: '@', type: 'A' },
        ],
      })
    ).toEqual(['start.example.test', 'example.test']);
  });

  it('ignores a declared rrset of another type, which the registrar may still answer', () => {
    const doc = { zone: 'example.test', hetzner_only: [{ name: 'mail', type: 'MX' }] };
    expect(hetznerOnlyNames(doc)).toEqual([]);
  });

  it('names nothing for a zone with no hetzner_only list', () => {
    expect(hetznerOnlyNames({ zone: 'example.test' })).toEqual([]);
  });
});

describe('unservedHostnames', () => {
  it('reads the real zone files: start.publicpress.co.uk is unserved until its marker is removed', () => {
    expect(unservedHostnames().has('start.publicpress.co.uk')).toBe(true);
  });
});
