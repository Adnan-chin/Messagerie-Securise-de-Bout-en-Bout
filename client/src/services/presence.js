import { isValidUsername } from './validation.js';

/**
 * Apply one server presence frame to the contact list without mutating it.
 *
 * Frames sent by server/src/ws/gateway.js:
 *   {type:"presence", user, online}               -> add or update the contact
 *   {type:"presence", user, online:false, hidden:true}
 *       AJOUT : ce compte vient de passer en PRIVÉ et nous ne l'avons pas
 *       cherché par son nom exact -> on le retire de la liste.
 *
 * Note : le serveur n'envoie la présence d'un compte privé qu'aux clients qui
 * l'ont demandé avec {type:"watch"} ; un nouveau nom reçu ici est donc
 * toujours un compte que l'on a le droit de voir.
 */
export function applyPresenceFrame(contacts, frame, currentUsername) {
  if (!Array.isArray(contacts) || frame?.type !== 'presence') return contacts;
  if (typeof frame.user !== 'string' || frame.user.length === 0 || typeof frame.online !== 'boolean') return contacts;
  if (frame.user === currentUsername) return contacts;

  // AJOUT : compte devenu privé -> retiré (nouveau tableau, l'ancien n'est pas modifié).
  if (frame.hidden === true) {
    return contacts.some((contact) => contact.username === frame.user)
      ? contacts.filter((contact) => contact.username !== frame.user)
      : contacts;
  }

  const next = [...contacts];
  const index = next.findIndex((contact) => contact.username === frame.user);
  const updated = {
    username: frame.user,
    online: frame.online,
    compatible: isValidUsername(frame.user),
  };
  if (index === -1) next.push(updated);
  else next[index] = { ...next[index], ...updated };
  return next.sort((a, b) => a.username.localeCompare(b.username));
}
