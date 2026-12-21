// Drapeaux de build. VITE_DEMO_MODE=true active le panneau de démonstration (soutenance) :
// hash court de la clé de message, époque et compteur de chaque message (guide §8.2).
export const DEMO_MODE = import.meta.env?.VITE_DEMO_MODE === 'true';
// Le journal de sécurité (identifiants de session, empreintes courtes) n'est affiché
// qu'en développement ou en mode démonstration (guide §5.3, point 4).
export const DEV_JOURNAL = DEMO_MODE || Boolean(import.meta.env?.DEV);

// Absence prolongée du contact : au-delà, la session locale est fermée (clés effacées).
// Doit être nettement supérieure à la durée d'un rechargement de page (quelques secondes).
// Réglable pour les tests/démos : VITE_PEER_ABSENCE_TIMEOUT_MS=8000.
const configuredTimeout = Number(import.meta.env?.VITE_PEER_ABSENCE_TIMEOUT_MS);
export const PEER_ABSENCE_TIMEOUT_MS = Number.isFinite(configuredTimeout) && configuredTimeout >= 5_000 ? configuredTimeout : 60_000;
