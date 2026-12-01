export const actors = [
  { id: "lector-demo", role: "lector", project: "P01", credential: "DEMO_READER_TOKEN" },
  { id: "autor-demo", role: "autor", project: "P01", credential: "DEMO_AUTHOR_TOKEN" },
  { id: "revisor-demo", role: "revisor", project: "P01", credential: "DEMO_REVIEWER_TOKEN" },
  { id: "revisor-otro", role: "revisor", project: "P02", credential: "DEMO_OTHER_REVIEWER_TOKEN" }
];

export const sources = new Map([
  ["F01", { id: "F01", project: "P01", title: "Fuente de prueba autorizada" }],
  ["F02", { id: "F02", project: "P02", title: "Fuente de prueba de otro proyecto" }]
]);
export const drafts = new Map([
  ["D01", { id: "D01", project: "P01", owner: "autor-demo" }],
  ["D02", { id: "D02", project: "P01", owner: "otro-autor" }],
  ["D03", { id: "D03", project: "P02", owner: "autor-demo" }],
  ["D04", { id: "D04", project: "P01", owner: "autor-demo" }]
]);

export const ownDraft = (actor, draft) =>
  Boolean(draft) && actor.role === "autor" && actor.project === draft.project && actor.id === draft.owner;

export function audit(service, action, outcome, { actor, resource, grant, reason } = {}) {
  console.log(JSON.stringify({
    type: "audit", time: new Date().toISOString(), service, action, outcome,
    actor, resource, grant, reason
  }));
}
