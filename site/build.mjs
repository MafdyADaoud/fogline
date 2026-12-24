// Builds the landing page into an output folder: node site/build.mjs <out-dir>
// WAITLIST_FORM_ACTION is the https address that receives the waitlist form.
import { copyFile, mkdir, readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const PLACEHOLDER = "{{WAITLIST_FORM_ACTION}}";
const source = fileURLToPath(new URL(".", import.meta.url));

export function render(html, formAction) {
  if (!formAction) throw new Error("WAITLIST_FORM_ACTION is not set");
  const url = new URL(formAction);
  if (url.protocol !== "https:") throw new Error("WAITLIST_FORM_ACTION must be an https address");
  if (!html.includes(PLACEHOLDER)) throw new Error(`index.html has no ${PLACEHOLDER}`);
  const escaped = url.href.replaceAll("&", "&amp;").replaceAll('"', "&quot;");
  return html.replaceAll(PLACEHOLDER, () => escaped);
}

export async function build(outDir, formAction) {
  const html = render(await readFile(join(source, "index.html"), "utf8"), formAction);
  await mkdir(outDir, { recursive: true });
  await writeFile(join(outDir, "index.html"), html);
  await copyFile(join(source, "map.png"), join(outDir, "map.png"));
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const outDir = process.argv[2];
  if (!outDir) throw new Error("usage: node site/build.mjs <out-dir>");
  await build(outDir, process.env.WAITLIST_FORM_ACTION);
}
