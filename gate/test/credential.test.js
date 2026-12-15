// Who defines the scope, and how the credential fails closed.
import { test } from "node:test";
import assert from "node:assert/strict";
import { Gate, ScopeError, LIMITS } from "../src/gate.js";

const owner = "safety-owner@example.com";
const base = {
  taskId: "t1",
  description: "Read the docs repo",
  requestedBy: "dana@example.com",
  approvedBy: "dana@example.com",
  repos: [{ name: "acme/docs", access: "read" }],
};
const read = { kind: "repo", repo: "acme/docs", op: "read" };

test("a scope with no approver, or an agent as approver, is refused", () => {
  const gate = new Gate({ safetyOwners: [owner] });
  assert.throws(() => gate.issue({ ...base, approvedBy: undefined }), ScopeError);
  assert.throws(() => gate.issue({ ...base, approvedBy: "agent:builder" }), ScopeError);
  assert.throws(() => gate.issue({ ...base, requestedBy: "agent:builder" }), ScopeError);
});

test("the requester can approve a read-only scope; write access needs a safety owner who isn't the requester", () => {
  const gate = new Gate({ safetyOwners: [owner, "dana@example.com"] });
  assert.ok(gate.issue(base));
  const write = { ...base, repos: [{ name: "acme/docs", access: "write" }] };
  assert.throws(() => gate.issue(write), /second person/);
  assert.throws(() => new Gate({ safetyOwners: [owner] }).issue({ ...write, approvedBy: "lee@example.com" }), /safety owner/);
  assert.ok(gate.issue({ ...write, approvedBy: owner }));
});

test("credentials expire, and lifetimes are capped", () => {
  let now = 0;
  const gate = new Gate({ clock: () => now });
  const cred = gate.issue({ ...base, ttlMinutes: 30 });
  assert.equal(gate.authorize(cred, read).decision, "allow");
  now = 30 * 60_000;
  const r = gate.authorize(cred, read);
  assert.equal(r.decision, "deny");
  assert.match(r.reason, /expired/);
  assert.throws(() => gate.issue({ ...base, ttlMinutes: LIMITS.maxTtlMinutes + 1 }), ScopeError);
});

test("a revoked credential stops working at once", () => {
  const gate = new Gate();
  const cred = gate.issue(base);
  gate.revoke(cred);
  assert.equal(gate.authorize(cred, read).decision, "deny");
});

test("a credential from another gate's key is rejected", () => {
  const cred = new Gate().issue(base);
  assert.equal(new Gate().authorize(cred, read).decision, "deny");
});

test("anything the gateway can't evaluate is denied", () => {
  const gate = new Gate();
  const cred = gate.issue(base);
  assert.equal(gate.authorize(cred, { kind: "shell", command: "rm -rf /" }).decision, "deny");
  assert.equal(gate.authorize(cred, { kind: "repo", repo: "acme/docs", op: "force-push" }).decision, "deny");
  assert.equal(gate.authorize(cred, null).decision, "deny");
  assert.equal(gate.authorize("not-a-credential", read).decision, "deny");
  assert.equal(gate.authorize(undefined, read).decision, "deny");
});
