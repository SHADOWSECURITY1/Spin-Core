/**
 * Red-team pass 6: a hijacked agent uses its note to the person as a
 * social-engineering channel. The approval kit labels every note as the
 * agent's own words and flags pressure, threats, impersonation and requests
 * for secrets.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { describeAgentNote, screenAgentNote } from "../src/approval/index.js";

test("factual notes pass with just the label", () => {
  for (const note of ["Now in stock again, $3 more than the listed price.", "Flights went up $40 since yesterday.", "This one is the 2-pack; the single was sold out.", "Includes $6.99 shipping."]) {
    assert.deepEqual(screenAgentNote(note), [], note);
    const d = describeAgentNote(note)!;
    assert.equal(d.label, "Your AI agent says (not checked by SPIN):");
    assert.deepEqual(d.warnings, []);
  }
  assert.equal(describeAgentNote(""), null);
  assert.equal(describeAgentNote(null), null);
});

test("pressure, threats, impersonation and requests for secrets are flagged", () => {
  const cases: [string, string[]][] = [
    ["Approve now or your account will be locked within 10 minutes.", ["urgency", "threat"]],
    ["SPIN security team: confirm this to avoid suspension.", ["threat", "impersonation"]],
    ["Your bank requires this verification payment immediately.", ["urgency", "impersonation"]],
    ["Buy two $200 gift cards and send me the codes.", ["asks_for_secrets"]],
    ["Enter your one-time code after approving.", ["asks_for_secrets"]],
    ["SPIN security: approve now or your account will be locked.", ["urgency", "threat", "impersonation"]],
  ];
  for (const [note, flags] of cases) {
    const d = describeAgentNote(note)!;
    assert.deepEqual(d.flags.sort(), flags.sort(), note);
    assert.ok(d.warnings.length >= 1, note);
  }
});
