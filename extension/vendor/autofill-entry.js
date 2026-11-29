// Entry point bundled into autofill.js (see README.md). It runs Proton's
// form detection (@protontech/autofill, a Fathom ruleset with trained
// models) over the page and exposes globalThis.P99Detect.run(), which
// returns the detected forms in DOM order:
// [{ form: Element|null, type: "login"|"register"|"password-change"|"recovery"|"noop",
//    fields: [{ el, type: "username"|"username-hidden"|"email"|"password"|"new-password"|"otp"|"identity"|"credit-card",
//               sub: "id:city"|... (identity fields) | null }] }]
// form is null for detected fields outside any form or cluster.
import {
  clearDetectionCache, getIdentityFieldType, getTypeScore, prepass, removeClassifierFlags,
  selectFormCandidates, shadowPiercingContains,
} from "@protontech/autofill";
import { rulesetMaker } from "@protontech/autofill/rulesets";
import { randomForestModelProvider } from "@protontech/autofill/models/random_forest";
import { FieldType, FormType, fieldTypes, formTypes } from "@protontech/autofill/types";

let ruleset = null;

// Element -> its best scoring type among `types`.
function best(facts, types) {
  const m = new Map();
  for (const type of types) {
    for (const fnode of facts.get(type)) {
      const score = getTypeScore(fnode, type);
      const prev = m.get(fnode.element);
      if (!prev || score > prev.score) m.set(fnode.element, { type, score });
    }
  }
  return m;
}

function run() {
  ruleset = ruleset || rulesetMaker(randomForestModelProvider);
  // Classify from scratch each time: the page may have changed since.
  for (const f of selectFormCandidates()) removeClassifierFlags(f, { preserveIgnored: false });
  removeClassifierFlags(document.documentElement, { preserveIgnored: false });
  clearDetectionCache();
  prepass(); // page-wide exclusions and clusters of fields outside <form>
  const facts = ruleset.against(document.body);
  facts.get("form");
  facts.get("field");
  const forms = [...best(facts, formTypes)].map(([form, { type }]) => ({ form, type, fields: [] }));
  const orphan = { form: null, type: FormType.NOOP, fields: [] };
  for (const [el, { type }] of best(facts, fieldTypes)) {
    const owner = forms.find(f => shadowPiercingContains(f.form, el)) || orphan;
    owner.fields.push({ el, type, sub: type === FieldType.IDENTITY ? getIdentityFieldType(el) || null : null });
  }
  if (orphan.fields.length) forms.push(orphan);
  const order = (a, b) => (a.compareDocumentPosition(b) & Node.DOCUMENT_POSITION_FOLLOWING ? -1 : 1);
  for (const f of forms) f.fields.sort((a, b) => order(a.el, b.el));
  clearDetectionCache();
  return forms.filter(f => f.type !== FormType.NOOP || f.fields.length);
}

if (!globalThis.P99Detect) globalThis.P99Detect = { run };
