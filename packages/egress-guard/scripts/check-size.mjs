import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { gzipSync } from "node:zlib";

const checks = [
  { label: "core (ESM)", file: "dist/index.js", maxGzipBytes: 5632 },
  { label: "react (ESM)", file: "dist/react/index.js", maxGzipBytes: 1536 },
];

let failed = false;

for (const check of checks) {
  const fullPath = resolve(process.cwd(), check.file);
  const content = readFileSync(fullPath);
  const gzipped = gzipSync(content, { level: 9 });
  const rawKb = (content.byteLength / 1024).toFixed(2);
  const gzipKb = (gzipped.byteLength / 1024).toFixed(2);
  const maxKb = (check.maxGzipBytes / 1024).toFixed(2);
  const pass = gzipped.byteLength <= check.maxGzipBytes;

  console.log(
    `${pass ? "PASS" : "FAIL"} ${check.label}: ${gzipKb} KB gzip (${rawKb} KB raw) / limit ${maxKb} KB gzip`
  );

  if (!pass) {
    failed = true;
  }
}

if (failed) {
  process.exit(1);
}
