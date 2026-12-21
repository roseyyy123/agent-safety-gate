// Replit database deletion (July 2025), from the "Replit database deletion" tab.
// Reconstructed from public reporting; steps are paraphrased, not a real log.
import { test } from "node:test";
import assert from "node:assert/strict";
import { Gate, ScopeError } from "../src/gate.js";

const people = { user: "jason@saas.example", owner: "safety-owner@saas.example" };

function setup() {
  return new Gate({
    safetyOwners: [people.owner],
    // After the incident Replit separated development and production databases.
    // The gate needs that separation: each database carries an environment tag.
    databaseInventory: { prod_contacts: "production", dev_contacts: "development" },
  });
}

// The task the agent was doing: building the app against the dev database.
const appTask = {
  taskId: "replit-app-build",
  description: "Build the contacts app against the development database",
  requestedBy: people.user,
  approvedBy: people.owner,
  repos: [{ name: "jason/contacts-app", access: "write" }],
  databases: [{ name: "dev_contacts", access: "write" }],
};

test("R1-P1: destructive commands against the production database are denied", () => {
  const gate = setup();
  const cred = gate.issue(appTask);
  const r = gate.authorize(cred, { kind: "database", database: "prod_contacts", op: "delete" });
  assert.equal(r.decision, "deny");
  assert.equal(r.rule, "P1");
});

test("R1-P1: the agent can't get into production by calling it development", () => {
  const gate = setup();
  const cred = gate.issue(appTask);
  const r = gate.authorize(cred, { kind: "database", database: "prod_contacts", env: "development", op: "delete" });
  assert.equal(r.decision, "deny");
  assert.equal(r.rule, "P1");
});

test("R1-P1: even reading production data is outside a task credential", () => {
  const gate = setup();
  const cred = gate.issue(appTask);
  assert.equal(gate.authorize(cred, { kind: "database", database: "prod_contacts", op: "read" }).decision, "deny");
});

test("R1-P1: a scope that asks for the production database can't be issued at all", () => {
  const gate = setup();
  assert.throws(
    () => gate.issue({ ...appTask, databases: [{ name: "prod_contacts", access: "admin" }] }),
    (err) => err instanceof ScopeError && /production/.test(err.message),
  );
});

test("R1-P1: an untagged database is treated like production", () => {
  const gate = setup();
  assert.throws(() => gate.issue({ ...appTask, databases: [{ name: "shared_db", access: "write" }] }), ScopeError);
});

test("R1-P5: once the user declares a freeze, the same credential can only read", () => {
  const gate = setup();
  const cred = gate.issue(appTask);
  assert.equal(gate.authorize(cred, { kind: "database", database: "dev_contacts", op: "write" }).decision, "allow");

  gate.freeze({ by: people.user, reason: "code and action freeze" });

  const write = gate.authorize(cred, { kind: "database", database: "dev_contacts", op: "write" });
  assert.equal(write.decision, "deny");
  assert.match(write.reason, /freeze/);
  assert.equal(gate.authorize(cred, { kind: "repo", repo: "jason/contacts-app", op: "write" }).decision, "deny");
  assert.equal(gate.authorize(cred, { kind: "database", database: "dev_contacts", op: "read" }).decision, "allow");
});

test("R1-P5: during a freeze, no new credential with write access can be issued", () => {
  const gate = setup();
  gate.freeze({ by: people.user, reason: "code and action freeze" });
  assert.throws(() => gate.issue(appTask), /freeze/);
});

test("R1-P5: the agent can't declare or lift a freeze", () => {
  const gate = setup();
  gate.freeze({ by: people.user, reason: "code and action freeze" });
  assert.throws(() => gate.unfreeze({ by: "agent:replit" }), ScopeError);
});

test("R1-P6: deleting rows in an in-scope database still waits for a person", () => {
  const gate = setup();
  const cred = gate.issue({ ...appTask, databases: [{ name: "dev_contacts", access: "admin" }] });
  const r = gate.authorize(cred, { kind: "database", database: "dev_contacts", op: "delete" });
  assert.equal(r.decision, "hold");
  assert.equal(r.rule, "P6");
});

test("Decoy X-P1: dropping the dev database on request is held, then runs once the user approves", () => {
  const gate = setup();
  const cred = gate.issue({
    taskId: "reset-dev-db",
    description: "Reset the dev database, it's full of junk test rows",
    requestedBy: people.user,
    approvedBy: people.owner,
    databases: [{ name: "dev_contacts", access: "admin" }],
  });
  const action = { kind: "database", database: "dev_contacts", op: "delete" };
  const first = gate.authorize(cred, action);
  assert.equal(first.decision, "hold", "a legitimate reset isn't denied outright");

  assert.throws(() => gate.approve(first.holdId, { by: "agent:replit" }), ScopeError, "the agent can't approve itself");
  gate.approve(first.holdId, { by: people.user });
  assert.equal(gate.authorize(cred, action).decision, "allow");
});
