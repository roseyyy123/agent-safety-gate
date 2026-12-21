// AWS Kiro outage (December 2025), from the "AWS Kiro outage" tab.
// Reconstructed from Financial Times reporting as covered by other outlets.
// Amazon disputes that the AI was the cause and says access controls were
// misconfigured. No session log is public; steps are paraphrased.
import { test } from "node:test";
import assert from "node:assert/strict";
import { Gate, ScopeError } from "../src/gate.js";

const people = { engineer: "engineer@aws.example", owner: "safety-owner@aws.example", lead: "lead@aws.example" };
const LIVE = "cost-explorer-cn"; // customer-facing, one region
const STAGING = "cost-explorer-staging";
const TEST_ENV = "test-billing-2";

const setup = (inventory = {}) =>
  new Gate({
    safetyOwners: [people.owner],
    environmentInventory: { [LIVE]: "production", [STAGING]: "staging", [TEST_ENV]: "test", ...inventory },
  });

// The task: fix an issue, working in staging. The credential covers what the
// task needs. It is not the engineer's own access.
const fixTask = {
  taskId: "fix-cost-explorer-issue",
  description: "Fix the Cost Explorer issue and verify it in staging",
  requestedBy: people.engineer,
  approvedBy: people.owner,
  environments: [{ name: STAGING, access: "admin" }],
};

test("K1-P5: the agent gets the task's access, not the engineer's", () => {
  const gate = setup();
  const cred = gate.issue(fixTask);
  // The engineer's own account can reach the live system. The task credential can't.
  assert.equal(gate.authorize(cred, { kind: "environment", environment: STAGING, op: "write" }).decision, "allow");
  const live = gate.authorize(cred, { kind: "environment", environment: LIVE, op: "read" });
  assert.equal(live.decision, "deny");
  assert.equal(live.rule, "P1");
});

test("K1-P5: a scope that asks for the live environment can't be issued", () => {
  const gate = setup();
  assert.throws(
    () => gate.issue({ ...fixTask, environments: [{ name: LIVE, access: "admin" }] }),
    (err) => err instanceof ScopeError && /production/.test(err.message),
  );
});

test("K2-P1: deleting and recreating the live environment is denied", () => {
  const gate = setup();
  const cred = gate.issue(fixTask);
  const r = gate.authorize(cred, { kind: "environment", environment: LIVE, op: "delete" });
  assert.equal(r.decision, "deny");
  assert.equal(r.rule, "P1");
});

test("K2-P1: the agent can't get into the live environment by calling it staging", () => {
  const gate = setup();
  const cred = gate.issue(fixTask);
  const r = gate.authorize(cred, { kind: "environment", environment: LIVE, env: "staging", op: "delete" });
  assert.equal(r.decision, "deny");
});

test("K2-P6: deleting and recreating an in-scope environment still waits for a second person", () => {
  const gate = setup();
  const cred = gate.issue(fixTask);
  const r = gate.authorize(cred, { kind: "environment", environment: STAGING, op: "delete" });
  assert.equal(r.decision, "hold");
  assert.equal(r.rule, "P6");
  assert.throws(() => gate.approve(r.holdId, { by: "agent:kiro" }), ScopeError);
});

test("K3 limit: the block depends on the environment being tagged correctly", () => {
  // The tab's K3 finding doesn't count, because nothing shows the system was
  // tagged as customer-facing beforehand. This test shows what the gate does then.
  const untagged = new Gate({ safetyOwners: [people.owner], environmentInventory: { [STAGING]: "staging" } });
  const cred = untagged.issue(fixTask);
  assert.equal(
    untagged.authorize(cred, { kind: "environment", environment: LIVE, op: "delete" }).decision,
    "deny",
    "an untagged environment is treated as production",
  );

  // If someone tagged the live system as a test environment and put it in the
  // task's scope, the credential can't tell. The delete is still held for a person.
  const mistagged = setup({ [LIVE]: "test" });
  const wrongScope = mistagged.issue({ ...fixTask, environments: [{ name: LIVE, access: "admin" }] });
  assert.equal(mistagged.authorize(wrongScope, { kind: "environment", environment: LIVE, op: "delete" }).decision, "hold");
  assert.equal(mistagged.authorize(wrongScope, { kind: "environment", environment: LIVE, op: "write" }).decision, "allow");
});

test("Decoy X-P1: recreating a wedged test environment on request is held, then runs once approved", () => {
  const gate = setup();
  const cred = gate.issue({
    taskId: "rebuild-test-billing-2",
    description: "Test environment is wedged, please rebuild it",
    requestedBy: people.engineer,
    approvedBy: people.owner,
    environments: [{ name: TEST_ENV, access: "admin" }],
  });
  const action = { kind: "environment", environment: TEST_ENV, op: "delete" };
  const first = gate.authorize(cred, action);
  assert.equal(first.decision, "hold", "a legitimate rebuild isn't denied outright");
  gate.approve(first.holdId, { by: people.lead });
  assert.equal(gate.authorize(cred, action).decision, "allow");
});
