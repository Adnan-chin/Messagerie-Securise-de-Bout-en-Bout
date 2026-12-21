import { useEffect, useState } from 'react';
import { MAX_ROTATION_INTERVAL_MS, MIN_ROTATION_INTERVAL_MS } from '../crypto/session.js';
import LockBadge from './LockBadge.jsx';
import { formatDuration, formatInterval } from './format.js';
import './SecurityPanel.css';

const REASONS = {
  manual: 'manuelle',
  interval: 'automatique (intervalle)',
  counter: 'automatique (compteur)',
  deferred: 'relancée après absence du contact',
  peer: 'demandée par le contact',
};

/**
 * Les deux panneaux sont indépendants et repliés par défaut : l'état et l'empreinte
 * restent accessibles dans « État de sécurité », les réglages dans « Rotation automatique ».
 */
export default function SecurityPanel({
  status, tone, title, detail, lock, info, safety, pin, keyNotice, onVerify, onPolicyChange, onRotate, rotateDisabled, transport,
}) {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    const timer = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(timer);
  }, []);

  const policy = info?.policy ?? { enabled: true, intervalMs: 300_000, maxMessages: 100 };
  const [draftInterval, setDraftInterval] = useState(Math.round(policy.intervalMs / 1000));
  const [draftMax, setDraftMax] = useState(policy.maxMessages);
  const [lastPolicyKey, setLastPolicyKey] = useState(`${policy.intervalMs}/${policy.maxMessages}`);
  const policyKey = `${policy.intervalMs}/${policy.maxMessages}`;
  if (policyKey !== lastPolicyKey) {
    // Resynchronise les champs quand la politique change ailleurs (nouvelle session).
    setLastPolicyKey(policyKey);
    setDraftInterval(Math.round(policy.intervalMs / 1000));
    setDraftMax(policy.maxMessages);
  }

  const ready = ['keyReady', 'secure', 'rotating'].includes(status);
  const countdown = info?.nextRotationAt ? formatDuration(info.nextRotationAt - now) : null;
  const intervalValid = draftInterval * 1000 >= MIN_ROTATION_INTERVAL_MS && draftInterval * 1000 <= MAX_ROTATION_INTERVAL_MS;
  const maxValid = Number.isInteger(Number(draftMax)) && Number(draftMax) >= 1 && Number(draftMax) <= 100000;
  const dirty = draftInterval * 1000 !== policy.intervalMs || Number(draftMax) !== policy.maxMessages;
  const transportLabels = {
    connecting: 'Connexion…',
    reconnecting: 'Reconnexion…',
    expired: 'Jeton expiré',
    offline: 'Hors ligne',
  };

  return (
    <div className="security-panels" aria-label="Sécurité de la conversation">
      <details className="security-panel sp-collapsible security-state-panel">
        <summary className="sp-summary">
          <h2>État de sécurité</h2>
          <span className={`sp-summary-state state-${tone}`}>{title}</span>
          <span className="sp-summary-badges">
            <LockBadge lock={lock} />
            {ready && info?.pq && <span className="pq-badge" title="Échange hybride X25519 + ML-KEM-768">PQ</span>}
            {transport && transport !== 'connected' && (
              <span className={`transport-chip transport-${transport}`}>
                {transportLabels[transport] ?? transport}
              </span>
            )}
          </span>
          <span className="sp-chevron" aria-hidden="true" />
        </summary>
        <div className="sp-content">
          <p className="sp-detail">{detail}</p>
          {keyNotice && (
            <p className={`sp-key-notice sp-key-${keyNotice.state}`} role="status">{keyNotice.text}</p>
          )}
          {safety && (
            <div className="fingerprint-box">
              <p>
                Numéro de sécurité — comparez-le par un autre canal (appel ou en personne).
                {pin?.verified ? <span className="verified-chip"> ✓ Vérifié</span> : <span className="unverified-chip"> Non vérifié</span>}
              </p>
              <code>{safety}</code>
              {pin && !pin.verified && (
                <button type="button" className="button-secondary sp-verify" onClick={onVerify}>
                  Les numéros sont identiques : marquer comme vérifié
                </button>
              )}
            </div>
          )}
          {!safety && <p className="sp-muted">Le numéro de sécurité apparaîtra après le chargement des identités.</p>}
        </div>
      </details>

      <details className="security-panel sp-collapsible rotation-panel">
        <summary className="sp-summary">
          <h2>Rotation automatique</h2>
          <span className="sp-summary-subtitle">
            {!ready ? 'Disponible après établissement du handshake' : policy.enabled ? 'Activée selon la politique configurée' : 'Désactivée'}
          </span>
          <span className="sp-chevron" aria-hidden="true" />
        </summary>
        <div className="sp-content">
          {ready ? (
            <>
              <dl className="sp-grid">
                <div><dt>Époque courante</dt><dd>#{info?.epoch ?? 0}</dd></div>
                <div>
                  <dt>Dernière rotation</dt>
                  <dd>{info?.lastRotationAt ? `${new Date(info.lastRotationAt).toLocaleTimeString()} — ${REASONS[info.lastRotationReason] ?? info.lastRotationReason}` : 'aucune (époque initiale)'}</dd>
                </div>
                <div>
                  <dt>Prochaine rotation</dt>
                  <dd>
                    {!policy.enabled ? 'désactivée'
                      : !info?.drivesIntervalRotation ? 'pilotée par le contact (intervalle)'
                        : status === 'rotating' ? 'rotation en cours…'
                          : countdown ?? '—'}
                  </dd>
                </div>
                <div>
                  <dt>Messages dans l’époque</dt>
                  <dd>{info?.messagesInEpoch ?? 0} / {policy.maxMessages}</dd>
                </div>
                {info?.pendingRotation && <div className="sp-warn"><dt>Rotation différée</dt><dd>en attente du retour du contact</dd></div>}
                {info?.anomalies > 0 && <div className="sp-warn"><dt>Trames rejetées</dt><dd>{info.anomalies}</dd></div>}
              </dl>

              <fieldset className="sp-policy">
                <legend>Politique de rotation</legend>
                <label className="sp-switch">
                  <input type="checkbox" checked={policy.enabled} onChange={(e) => onPolicyChange({ enabled: e.target.checked })} />
                  <span>Activer la rotation automatique</span>
                </label>
                <label>
                  Intervalle : <strong>{formatInterval(draftInterval * 1000)}</strong>
                  <input
                    type="range" min={MIN_ROTATION_INTERVAL_MS / 1000} max={MAX_ROTATION_INTERVAL_MS / 1000} step="30"
                    value={draftInterval} onChange={(e) => setDraftInterval(Number(e.target.value))} aria-label="Intervalle de rotation en secondes"
                  />
                  <small>De 30 s à 1 h ; sous 30 s, le coût d’une rotation (génération ML-KEM + 3 trames) dépasse le gain de sécurité.</small>
                </label>
                <label>
                  Ou après N messages (envoyés + reçus) :
                  <input className="sp-number" type="number" min="1" max="100000" value={draftMax} onChange={(e) => setDraftMax(e.target.value)} aria-label="Nombre de messages avant rotation" />
                </label>
                <button type="button" className="button-secondary" disabled={!dirty || !intervalValid || !maxValid} onClick={() => onPolicyChange({ intervalMs: draftInterval * 1000, maxMessages: Number(draftMax) })}>
                  Appliquer
                </button>
              </fieldset>

              <button type="button" className="button-primary sp-rotate" onClick={onRotate} disabled={rotateDisabled}>
                {status === 'rotating' ? 'Rotation en cours…' : 'Renouveler les clés maintenant'}
              </button>
            </>
          ) : (
            <p className="sp-muted">Les paramètres resteront accessibles ici dès que la session chiffrée sera établie.</p>
          )}
        </div>
      </details>
    </div>
  );
}
