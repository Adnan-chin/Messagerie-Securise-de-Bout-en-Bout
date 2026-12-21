/** Ligne non chiffrée insérée dans le fil : « Session établie », « Clés renouvelées »… (guide §8.1). */
export default function SystemMessage({ text, at }) {
  return (
    <li className="system-message" role="status">
      <span aria-hidden="true">⌑</span>
      <span>{text}</span>
      {at ? <time dateTime={new Date(at).toISOString()}>{new Date(at).toLocaleTimeString()}</time> : null}
    </li>
  );
}
