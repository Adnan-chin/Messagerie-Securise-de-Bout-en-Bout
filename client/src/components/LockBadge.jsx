const LABELS = {
  pending: 'Canal non sécurisé : handshake en cours ou absent',
  secure: 'Canal chiffré de bout en bout',
  failed: 'Échec de vérification : aucune clé dérivée',
};

/** Cadenas d'état (guide §8.2) : gris pendant le handshake, vert une fois root_key dérivée, rouge en cas d'échec. */
export default function LockBadge({ lock = 'pending' }) {
  const state = LABELS[lock] ? lock : 'pending';
  return (
    <span className={`lock-badge lock-${state}`} role="img" aria-label={LABELS[state]} title={LABELS[state]}>
      <svg viewBox="0 0 24 24" width="18" height="18" aria-hidden="true" focusable="false">
        {state === 'secure'
          ? <path d="M7 10V7a5 5 0 0 1 10 0v3" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" />
          : <path d="M7 10V7a5 5 0 0 1 9.5-2.2" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" />}
        <rect x="5" y="10" width="14" height="10" rx="2.5" fill="currentColor" />
      </svg>
    </span>
  );
}
