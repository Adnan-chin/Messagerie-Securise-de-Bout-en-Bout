/** Mode démonstration (VITE_DEMO_MODE=true) : prouve au jury que chaque message a une clé différente. */
export default function DemoPanel({ rows, journal }) {
  return (
    <section className="demo-panel" aria-label="Mode démonstration">
      <h2>Mode démonstration</h2>
      <p>
        Pour chaque message : époque, compteur, empreinte courte (SHA-256, 4 octets) de la clé de message et du
        ciphertext. Les clés elles-mêmes ne sont jamais affichées.
      </p>
      {rows.length === 0 ? <p className="empty-state">Aucun message chiffré pour le moment.</p> : (
        <table className="demo-table">
          <thead><tr><th>Sens</th><th>Époque</th><th>Compteur</th><th>Hash clé de message</th><th>Hash ciphertext</th></tr></thead>
          <tbody>
            {rows.map((row) => (
              <tr key={row.id}>
                <td>{row.direction === 'sent' ? 'envoyé' : 'reçu'}</td><td>{row.epoch}</td><td>{row.counter}</td>
                <td>{row.keyHash}</td><td>{row.ctHash}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {journal.length > 0 && (
        <>
          <h2 style={{ marginTop: 18 }}>Journal de sécurité (développement)</h2>
          <ul className="event-list">{journal.map((line, i) => <li key={`${i}-${line}`}>{line}</li>)}</ul>
        </>
      )}
    </section>
  );
}
