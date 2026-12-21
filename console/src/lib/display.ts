import fictionalDirectory from '../../demo/directory.json';

// The sandbox has a deliberately public, fictional directory. Never replace
// identifiers in API calls, authorization checks, evidence or exports.
const labels: Record<string, string> =
  import.meta.env.MODE === 'sandbox' ? fictionalDirectory : {};

export function sampleName(id: unknown): string | undefined {
  return typeof id === 'string' && Object.hasOwn(labels, id) ? labels[id] : undefined;
}

export function ownerLabel(id?: string | null): string {
  if (!id) return '—';
  return sampleName(id) ?? (id.length > 18 ? id.slice(0, 8) + '…' + id.slice(-5) : id);
}
