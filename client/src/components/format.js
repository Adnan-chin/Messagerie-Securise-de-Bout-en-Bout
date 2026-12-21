export const formatDuration = (ms) => {
  const total = Math.max(0, Math.round(ms / 1000));
  const m = Math.floor(total / 60);
  const s = total % 60;
  return `${String(m).padStart(2, '0')}:${String(s).padStart(2, '0')}`;
};

export const formatInterval = (ms) => (ms % 60_000 === 0 ? `${ms / 60_000} min` : ms < 60_000 ? `${ms / 1000} s` : `${Math.floor(ms / 60_000)} min ${(ms % 60_000) / 1000} s`);
