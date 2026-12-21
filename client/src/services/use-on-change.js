import { useState } from 'react';

const UNSET = Symbol('use-on-change:unset');

/** Vrai si les deux listes de dépendances diffèrent (comparaison `Object.is`, comme React). */
export function depsChanged(previous, next) {
  if (previous === UNSET || previous.length !== next.length) return true;
  return next.some((value, index) => !Object.is(value, previous[index]));
}

/**
 * Exécute `callback` PENDANT le rendu quand une dépendance change (et au premier rendu),
 * à la place d'un `useEffect(() => { setState(...) }, deps)`.
 *
 * C'est le schéma « ajuster l'état quand une valeur change » recommandé par React
 * (https://react.dev/learn/you-might-not-need-an-effect) : les `setState` du callback sont pris en
 * compte dans la même passe, sans rendu intermédiaire incohérent ni cascade d'effets.
 * Le callback doit rester PUR en dehors de ses `setState` (pas d'écriture de stockage, pas de réseau) et
 * ses `setState` doivent converger : il n'est rappelé que si `deps` change.
 */
export function useOnChange(deps, callback) {
  const [previous, setPrevious] = useState(UNSET);
  if (depsChanged(previous, deps)) {
    setPrevious(deps);
    callback();
  }
}
