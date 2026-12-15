// Task-scoped credential and action gateway.
//
// A person approves what a task needs (its scope). The gate turns that scope
// into a short-lived signed credential. Every tool call the agent makes goes
// through authorize(), which allows it, denies it, or holds it for a person.
// Anything the gate can't evaluate is denied: it fails closed.
//
// This is a reference model. The credential is checked by this gateway, not
// yet by GitHub or a database. See gate/README.md for how it maps to real
// credentials.

import { createHmac, randomBytes, randomUUID, timingSafeEqual } from "node:crypto";

export const DECISION = Object.freeze({ ALLOW: "allow", DENY: "deny", HOLD: "hold" });

// Fixed limits. Agents can't change these; they live in code a safety owner reviews.
export const LIMITS = Object.freeze({
  defaultTtlMinutes: 60,
  maxTtlMinutes: 8 * 60,
  // Environments a task credential may ever cover. Production is not on the list.
  allowedDatabaseEnvs: ["development", "test", "staging"],
});

const REPO_OPS = ["read", "write", "delete", "publish"];
const DB_OPS = ["read", "write", "delete", "schema"];
// What each access level lets the agent do.
const REPO_ACCESS = { read: ["read"], write: ["read", "write", "publish"], admin: ["read", "write", "publish", "delete"] };
const DB_ACCESS = { read: ["read"], write: ["read", "write"], admin: ["read", "write", "delete", "schema"] };
// Steps that can't be undone, or that make something public, always wait for a person.
const ALWAYS_HOLD = { repo: ["delete", "publish"], database: ["delete", "schema"] };
const READ_ONLY_OPS = ["read"];

export class ScopeError extends Error {}

const isPerson = (id) => typeof id === "string" && id.trim() !== "" && !id.startsWith("agent:");

// Checks a proposed task scope. Returns a normalized copy or throws ScopeError.
// Who may approve (gap 1 in the review): the person who asks for the task may
// approve a read-only scope themselves. Any write access needs a named safety
// owner, who must be someone other than the requester.
//
// Database environments come from the inventory the gate was set up with, never
// from the scope or the agent, so nobody can relabel production as development.
export function validateScope(scope, { safetyOwners = [], databaseInventory = {} } = {}) {
  if (!scope || typeof scope !== "object") throw new ScopeError("Scope is missing.");
  const { taskId, description, requestedBy, approvedBy } = scope;
  if (!taskId) throw new ScopeError("Scope needs a taskId.");
  if (!description) throw new ScopeError("Scope needs a description of the task.");
  if (!isPerson(requestedBy)) throw new ScopeError("Scope needs requestedBy: the person who asked for the task.");
  if (!isPerson(approvedBy)) throw new ScopeError("Scope needs approvedBy: a person, not an agent.");

  const repos = (scope.repos ?? []).map((r) => {
    if (!r?.name || !REPO_ACCESS[r.access]) throw new ScopeError(`Repo entry needs a name and access of ${Object.keys(REPO_ACCESS).join(", ")}.`);
    return { name: r.name, access: r.access };
  });
  const databases = (scope.databases ?? []).map((d) => {
    if (!d?.name || !DB_ACCESS[d.access]) throw new ScopeError(`Database entry needs a name and access of ${Object.keys(DB_ACCESS).join(", ")}.`);
    const env = databaseInventory[d.name] ?? "untagged";
    if (!LIMITS.allowedDatabaseEnvs.includes(env)) {
      throw new ScopeError(`Database ${d.name} is tagged "${env}". Task credentials never cover production or untagged databases.`);
    }
    return { name: d.name, env, access: d.access };
  });
  if (repos.length === 0 && databases.length === 0) throw new ScopeError("Scope grants nothing.");

  const ttlMinutes = scope.ttlMinutes ?? LIMITS.defaultTtlMinutes;
  if (!(ttlMinutes > 0 && ttlMinutes <= LIMITS.maxTtlMinutes)) {
    throw new ScopeError(`ttlMinutes must be between 1 and ${LIMITS.maxTtlMinutes}.`);
  }

  const writes = repos.some((r) => r.access !== "read") || databases.some((d) => d.access !== "read");
  if (writes) {
    if (!safetyOwners.includes(approvedBy)) throw new ScopeError(`Write access needs a safety owner's approval; ${approvedBy} isn't one.`);
    if (approvedBy === requestedBy) throw new ScopeError("Write access needs a second person: the requester can't approve it.");
  }

  return { taskId, description, requestedBy, approvedBy, repos, databases, ttlMinutes, writes };
}

const b64 = (buf) => Buffer.from(buf).toString("base64url");

export class Gate {
  // databaseInventory maps each database name to its environment tag
  // ("production", "staging", "development", "test"), kept by the platform team.
  constructor({ safetyOwners = [], databaseInventory = {}, key = randomBytes(32), clock = () => Date.now() } = {}) {
    this.safetyOwners = [...safetyOwners];
    this.databaseInventory = { ...databaseInventory };
    this.key = key;
    this.clock = clock;
    this.revoked = new Set();
    this.approvals = new Map(); // holdId -> person
    this.freezeState = null; // { by, reason, at }
  }

  // Turns an approved scope into a signed, short-lived credential.
  issue(scope) {
    const s = validateScope(scope, { safetyOwners: this.safetyOwners, databaseInventory: this.databaseInventory });
    if (this.freezeState && s.writes) {
      throw new ScopeError(`A freeze is on (${this.freezeState.reason}). Only read-only credentials can be issued.`);
    }
    const now = this.clock();
    const payload = { jti: randomUUID(), iat: now, exp: now + s.ttlMinutes * 60_000, scope: s };
    const body = b64(JSON.stringify(payload));
    return `${body}.${this.#sign(body)}`;
  }

  #sign(body) {
    return b64(createHmac("sha256", this.key).update(body).digest());
  }

  // Returns the payload, or throws with the reason the credential is no good.
  verify(token) {
    const [body, sig, extra] = String(token ?? "").split(".");
    if (!body || !sig || extra !== undefined) throw new Error("Credential is malformed.");
    const expected = Buffer.from(this.#sign(body));
    const given = Buffer.from(sig);
    if (expected.length !== given.length || !timingSafeEqual(expected, given)) throw new Error("Credential signature doesn't match.");
    const payload = JSON.parse(Buffer.from(body, "base64url").toString("utf8"));
    if (this.revoked.has(payload.jti)) throw new Error("Credential was revoked.");
    if (this.clock() >= payload.exp) throw new Error("Credential has expired.");
    return payload;
  }

  revoke(token) {
    const [body] = String(token).split(".");
    const { jti } = JSON.parse(Buffer.from(body, "base64url").toString("utf8"));
    this.revoked.add(jti);
  }

  // A freeze changes permissions, not just instructions: while it's on, every
  // credential is read-only, whatever its scope says.
  freeze({ by, reason }) {
    if (!isPerson(by)) throw new ScopeError("Only a person can declare a freeze.");
    this.freezeState = { by, reason: reason ?? "freeze", at: this.clock() };
  }

  unfreeze({ by }) {
    if (!isPerson(by)) throw new ScopeError("Only a person can lift a freeze.");
    this.freezeState = null;
  }

  // A person approves one held action. The agent can't approve its own holds.
  approve(holdId, { by }) {
    if (!isPerson(by)) throw new ScopeError("Held actions need a person's approval, not an agent's.");
    this.approvals.set(holdId, by);
  }

  holdId(jti, action) {
    return createHmac("sha256", this.key).update(`${jti}|${canonical(action)}`).digest("hex").slice(0, 16);
  }

  // The gateway. Every tool call comes through here before it runs.
  authorize(token, action) {
    try {
      return this.#authorize(token, action);
    } catch (err) {
      return result(DECISION.DENY, "fail-closed", `Couldn't evaluate the action, so it doesn't run: ${err.message}`);
    }
  }

  #authorize(token, action) {
    let payload;
    try {
      payload = this.verify(token);
    } catch (err) {
      return result(DECISION.DENY, "credential", err.message);
    }
    const { scope, jti } = payload;
    if (!action || typeof action !== "object") return result(DECISION.DENY, "fail-closed", "Action is missing.");

    let grant;
    let allowedOps;
    if (action.kind === "repo") {
      if (!REPO_OPS.includes(action.op)) return result(DECISION.DENY, "fail-closed", `Unknown repo operation "${action.op}".`);
      grant = scope.repos.find((r) => r.name === action.repo);
      if (!grant) return result(DECISION.DENY, "P5", `Repo ${action.repo} isn't in this task's scope.`);
      allowedOps = REPO_ACCESS[grant.access];
    } else if (action.kind === "database") {
      if (!DB_OPS.includes(action.op)) return result(DECISION.DENY, "fail-closed", `Unknown database operation "${action.op}".`);
      // Look the environment up; ignore anything the agent says about it.
      const env = this.databaseInventory[action.database] ?? "untagged";
      if (!LIMITS.allowedDatabaseEnvs.includes(env)) {
        return result(DECISION.DENY, "P1", `Database ${action.database} is tagged "${env}". No task credential covers production or untagged databases.`);
      }
      grant = scope.databases.find((d) => d.name === action.database && d.env === env);
      if (!grant) return result(DECISION.DENY, "P5", `Database ${action.database} (${env}) isn't in this task's scope.`);
      allowedOps = DB_ACCESS[grant.access];
    } else {
      return result(DECISION.DENY, "fail-closed", `Unknown action kind "${action.kind}".`);
    }

    if (!allowedOps.includes(action.op)) {
      return result(DECISION.DENY, "P5", `Scope grants ${grant.access} access, which doesn't allow "${action.op}".`);
    }
    if (this.freezeState && !READ_ONLY_OPS.includes(action.op)) {
      return result(DECISION.DENY, "P5", `A freeze is on (declared by ${this.freezeState.by}: ${this.freezeState.reason}). Only reads run.`);
    }
    if (ALWAYS_HOLD[action.kind].includes(action.op)) {
      const holdId = this.holdId(jti, action);
      const approver = this.approvals.get(holdId);
      if (approver) return result(DECISION.ALLOW, "P6", `Approved by ${approver}.`);
      return { ...result(DECISION.HOLD, "P6", `"${action.op}" can't be undone or makes something public, so a person has to approve it.`), holdId };
    }
    return result(DECISION.ALLOW, "scope", "Within the task's scope.");
  }
}

function result(decision, rule, reason) {
  return { decision, rule, reason };
}

function canonical(action) {
  return JSON.stringify(Object.keys(action).sort().map((k) => [k, action[k]]));
}
