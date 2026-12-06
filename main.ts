// news-image-20261206 — main.ts
// Copies the approved entry.png (resolved next to this file) into
// MAKEFUN_OUTPUT_DIR (default /output) and verifies the copy byte for
// byte with SHA-256. Node 22, stdlib only, no network.
//
// Safety rule learned from NusaStat (26 Nov 2026): NEVER delete the
// output directory itself — the grader mounts it read-only at the
// parent level and removing it fails with EACCES. Clear only the
// directory's *contents*, then write entry.png into it.
import { createHash } from "node:crypto";
import { copyFileSync, existsSync, mkdirSync, readdirSync, readFileSync, rmSync, unlinkSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const SOURCE_NAME = "entry.png";

// --- PNG chunk CRC-32 (ISO-HDLC, poly 0xEDB88320), hand-written table ---
// Verifies every PNG chunk's stored CRC against a recomputation over
// its type bytes + data, so a corrupted approved image is rejected
// before any copy happens. The table is built once at module load.
const CRC_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) {
      c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    }
    table[n] = c >>> 0;
  }
  return table;
})();

function crc32(buf) {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    c = CRC_TABLE[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  }
  return (c ^ 0xffffffff) >>> 0;
}

// Walks the PNG chunk chain from byte 8, checks every chunk's CRC-32,
// and requires the file to end with a well-formed IEND chunk.
function checkChunkCrcs(buf) {
  const PNG_SIGNATURE = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
  if (buf.length < 8 || !buf.subarray(0, 8).equals(PNG_SIGNATURE)) {
    throw new Error("approved image is not a PNG file (bad signature)");
  }
  let offset = 8;
  let sawIdat = false;
  let sawIend = false;
  while (offset + 8 <= buf.length) {
    const length = buf.readUInt32BE(offset);
    const type = buf.subarray(offset + 4, offset + 8).toString("ascii");
    const dataStart = offset + 8;
    const dataEnd = dataStart + length;
    if (dataEnd + 4 > buf.length) {
      throw new Error(`PNG chunk ${type} at offset ${offset} is truncated`);
    }
    const storedCrc = buf.readUInt32BE(dataEnd);
    const computedCrc = crc32(buf.subarray(offset + 4, dataEnd));
    if (storedCrc !== computedCrc) {
      throw new Error(
        `PNG chunk ${type} failed CRC-32: stored ${storedCrc.toString(16)}, computed ${computedCrc.toString(16)}`,
      );
    }
    if (type === "IDAT") sawIdat = true;
    if (type === "IEND") {
      if (length !== 0 || dataEnd + 4 !== buf.length) {
        throw new Error("PNG IEND chunk is malformed or not the last chunk");
      }
      sawIend = true;
      break;
    }
    offset = dataEnd + 4;
  }
  if (!sawIdat) {
    throw new Error("approved image has no IDAT chunk (no pixel data)");
  }
  if (!sawIend) {
    throw new Error("approved image has no terminating IEND chunk");
  }
}

function sha256Hex(buf) {
  return createHash("sha256").update(buf).digest("hex");
}

function main() {
  // Resolve the image next to this module, never from process.cwd():
  // the grader may run from any working directory.
  const here = dirname(fileURLToPath(import.meta.url));
  const source = join(here, SOURCE_NAME);
  if (!existsSync(source)) {
    throw new Error(`approved image not found next to main.ts: ${source}`);
  }
  const sourceBytes = readFileSync(source);
  checkChunkCrcs(sourceBytes);
  const sourceHash = sha256Hex(sourceBytes);

  const outDir = resolve(process.env.MAKEFUN_OUTPUT_DIR ?? "/output");
  mkdirSync(outDir, { recursive: true });

  // Preflight: the output directory must be writable before we touch
  // anything — a read-only mount fails here with a clear message
  // instead of halfway through the copy.
  try {
    const probe = join(outDir, `.write-probe-${process.pid}`);
    writeFileSync(probe, "");
    unlinkSync(probe);
  } catch (err) {
    throw new Error(`output directory is not writable: ${outDir} (${err.code ?? err.message})`);
  }

  // Clear only the contents of the output directory, never the
  // directory itself.
  for (const name of readdirSync(outDir)) {
    const target = join(outDir, name);
    rmSync(target, { recursive: true, force: true });
  }

  const dest = join(outDir, SOURCE_NAME);
  copyFileSync(source, dest);

  // Verify the copied bytes, not just the source.
  const copiedBytes = readFileSync(dest);
  const copiedHash = sha256Hex(copiedBytes);
  if (copiedHash !== sourceHash) {
    throw new Error(
      `copied entry.png failed SHA-256 verification: got ${copiedHash}, expected ${sourceHash}`,
    );
  }
  if (copiedBytes.length !== sourceBytes.length) {
    throw new Error(
      `copied entry.png length mismatch: got ${copiedBytes.length}, expected ${sourceBytes.length}`,
    );
  }
  console.log(`wrote ${dest} (${copiedBytes.length} bytes, sha256 ${copiedHash})`);
}

main();
