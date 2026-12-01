export async function readJson(request) {
  if (request.headers["content-type"]?.split(";")[0]?.trim() !== "application/json") {
    throw new Error("content_type");
  }
  const chunks = [];
  let size = 0;
  for await (const chunk of request.iterator({ destroyOnReturn: false })) {
    size += Buffer.byteLength(chunk);
    if (size > 4096) {
      request.resume();
      throw new Error("body_too_large");
    }
    chunks.push(Buffer.from(chunk));
  }
  return JSON.parse(Buffer.concat(chunks).toString("utf8"));
}

export function oneStringField(body, key) {
  if (!body || typeof body !== "object" || Array.isArray(body) ||
      Object.keys(body).length !== 1 || typeof body[key] !== "string") {
    throw new Error("invalid_body");
  }
  return body[key];
}
