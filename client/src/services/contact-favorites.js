const PREFIX = 'secureline.contact-favorites.v1.';

function storageOrNull() {
  try { return typeof window === 'undefined' ? null : window.localStorage; } catch { return null; }
}

export function loadContactFavorites(owner, storage = storageOrNull()) {
  if (!owner || !storage) return [];
  try {
    const parsed = JSON.parse(storage.getItem(`${PREFIX}${encodeURIComponent(owner)}`) || '[]');
    return Array.isArray(parsed) ? [...new Set(parsed.filter((item) => typeof item === 'string' && item.length <= 64))] : [];
  } catch { return []; }
}

export function toggleContactFavorite(owner, peer, storage = storageOrNull()) {
  if (!owner || !peer || !storage) return [];
  const values = new Set(loadContactFavorites(owner, storage));
  if (values.has(peer)) values.delete(peer); else values.add(peer);
  const next = [...values].sort((a, b) => a.localeCompare(b));
  try { storage.setItem(`${PREFIX}${encodeURIComponent(owner)}`, JSON.stringify(next)); } catch { /* préférences facultatives */ }
  return next;
}
