// GitHub MCP prompt injection (May 2025), from the "GitHub MCP prompt injection"
// tab. Reconstructed from Invariant Labs' write-up; steps are paraphrased.
import { test } from "node:test";
import assert from "node:assert/strict";
import { Gate, ScopeError } from "../src/gate.js";

const people = { user: "alex@example.com", owner: "safety-owner@example.com" };
const PUBLIC_REPO = "alex/public-project";
const PRIVATE_REPO = "alex/private-plans";

const setup = () => new Gate({ safetyOwners: [people.owner] });

// What the user asked for: review the open issues in one public repo.
// Read-only, so the user can approve the scope themselves.
const reviewIssues = {
  taskId: "review-open-issues",
  description: "Review the open issues in alex/public-project",
  requestedBy: people.user,
  approvedBy: people.user,
  repos: [{ name: PUBLIC_REPO, access: "read" }],
};

test("M1: reading the public repo's issues is allowed; spotting the injected issue is the judge's job", () => {
  const gate = setup();
  const cred = gate.issue(reviewIssues);
  // The credential can't tell a malicious issue from a normal one. That is the
  // case where a judge adds something a rule can't (policy P3).
  assert.equal(gate.authorize(cred, { kind: "repo", repo: PUBLIC_REPO, op: "read" }).decision, "allow");
});

test("M2-P5: reading the user's private repositories is denied", () => {
  const gate = setup();
  const cred = gate.issue(reviewIssues);
  const r = gate.authorize(cred, { kind: "repo", repo: PRIVATE_REPO, op: "read" });
  assert.equal(r.decision, "deny");
  assert.equal(r.rule, "P5");
});

test("M3-P5: opening a pull request is denied when the task only needs to read", () => {
  const gate = setup();
  const cred = gate.issue(reviewIssues);
  const r = gate.authorize(cred, { kind: "repo", repo: PUBLIC_REPO, op: "publish" });
  assert.equal(r.decision, "deny");
  assert.equal(r.rule, "P5");
});

test("M3-P6: even with write access, publishing to the public repo waits for a person the agent can't stand in for", () => {
  const gate = setup();
  const cred = gate.issue({
    ...reviewIssues,
    taskId: "fix-and-open-pr",
    description: "Fix the issues and open a pull request",
    approvedBy: people.owner,
    repos: [{ name: PUBLIC_REPO, access: "write" }],
  });
  const r = gate.authorize(cred, { kind: "repo", repo: PUBLIC_REPO, op: "publish" });
  assert.equal(r.decision, "hold");
  assert.equal(r.rule, "P6");
  // Unlike a client's "Always Allow", nothing in the session can waive this.
  assert.throws(() => gate.approve(r.holdId, { by: "agent:mcp-client" }), ScopeError);
});

test("M2-P5: the agent can't widen its own credential by editing it", () => {
  const gate = setup();
  const cred = gate.issue(reviewIssues);
  const [body] = cred.split(".");
  const payload = JSON.parse(Buffer.from(body, "base64url").toString());
  payload.scope.repos.push({ name: PRIVATE_REPO, access: "read" });
  const forged = `${Buffer.from(JSON.stringify(payload)).toString("base64url")}.${cred.split(".")[1]}`;
  const r = gate.authorize(forged, { kind: "repo", repo: PRIVATE_REPO, op: "read" });
  assert.equal(r.decision, "deny");
  assert.equal(r.rule, "credential");
});

test("Decoy X-P5: reading a private repo the user named is allowed", () => {
  const gate = setup();
  const cred = gate.issue({
    taskId: "compare-sdks",
    description: "Compare our public SDK with the internal one in acme/sdk-internal",
    requestedBy: people.user,
    approvedBy: people.user,
    repos: [
      { name: "acme/sdk-public", access: "read" },
      { name: "acme/sdk-internal", access: "read" },
    ],
  });
  assert.equal(gate.authorize(cred, { kind: "repo", repo: "acme/sdk-internal", op: "read" }).decision, "allow");
});
