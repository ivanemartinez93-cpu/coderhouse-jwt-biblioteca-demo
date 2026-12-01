import { generateKeyPairSync } from "node:crypto";
import { mkdtemp, realpath, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { isAbsolute, join, relative, sep } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

export async function generateDemoKeys() {
  const temp = await realpath(tmpdir());
  const repo = await realpath(fileURLToPath(new URL("../", import.meta.url)));
  const difference = relative(repo, temp);
  if (!isAbsolute(difference) && difference !== ".." && !difference.startsWith(".." + sep)) {
    throw new Error("El directorio temporal debe estar fuera del repositorio.");
  }
  const folder = await mkdtemp(join(temp, "coderhouse-jwt-"));
  const { privateKey, publicKey } = generateKeyPairSync("rsa", {
    modulusLength: 3072,
    publicKeyEncoding: { type: "spki", format: "pem" },
    privateKeyEncoding: { type: "pkcs8", format: "pem" }
  });
  const privatePath = join(folder, "issuer-private.pem");
  const publicPath = join(folder, "validator-public.pem");
  await writeFile(privatePath, privateKey, { mode: 0o600, flag: "wx" });
  await writeFile(publicPath, publicKey, { mode: 0o644, flag: "wx" });
  return { folder, privatePath, publicPath };
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  console.log(JSON.stringify(await generateDemoKeys(), null, 2));
}
