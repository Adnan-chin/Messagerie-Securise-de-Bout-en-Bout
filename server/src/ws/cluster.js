// ws/cluster.js
// -----------------------------------------------------------------------------
// The "cluster" is everything the WebSocket gateway must SHARE with the other
// server instances to behave as one server. It is an interface with two
// interchangeable backends:
//
//   createLocalCluster()  memory of this process        (REDIS_URL empty)
//   createRedisCluster()  Redis                         (REDIS_URL set)
//
// Interface (every method is async):
//   instanceId, relayBudget, watchBudget
//   start() / stop() / ping()
//   onEvent(fn)  events sent by any instance: fn(ev), ev.k is one of
//                 'presence' {id,u,online,pub}   a user came online / went offline
//                 'vis'      {id,u,pub}          visibility changed (public/private)
//                 'user'     {id,text}           deliver text to every tab of a user
//                 'sock'     {s,text,rk}         deliver text to ONE socket
//   onResync(fn)  Redis came back with lost data: re-register local sockets
//   register(user, sock)  -> true if the user was offline until now
//   unregister(user, sockId) -> true if it was the user's last socket anywhere
//   onlineUsers() -> [{id, username, isPublic}]      onlineAmong(ids) -> Set
//   lookup(username) -> {id, sockets:[{s,i,c,p,t,ts}]} | null   (live sockets only)
//   setVisibility(id, isPublic) -> {username, changed} | null (null = offline)
//   broadcast(ev) (all instances, this one included) / sendTo(instanceId, ev)
//   routeCreate / routeGet / routeClaim / routeDelete   handshake routes
// -----------------------------------------------------------------------------
import { createLocalCluster } from './cluster_local.js';
import { createRedisCluster } from './cluster_redis.js';

/** Backend chosen from the environment: Redis when REDIS_URL is set. */
export async function createClusterFromEnv(env = process.env) {
  const url = (env.REDIS_URL ?? '').trim();
  const instanceId = (env.INSTANCE_ID ?? '').trim() || undefined;
  if (!url) return createLocalCluster({ instanceId });
  return createRedisCluster({ url, instanceId });
}

export { createLocalCluster, createRedisCluster };
