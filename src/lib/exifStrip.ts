import {friendlyError} from "./observability.ts";
// EXIF / metadata stripping for uploaded photos and document images.
//
// Camera EXIF can carry GPS coordinates that bypass every coordinate
// control in the app, so image bytes are stripped before hashing,
// staging, reservation or storage on every upload path. Callers must use
// the returned file's name/type/size downstream (the quarantine sha256
// then pins the stripped bytes, not the camera original).
//
// NOTE: client-side stripping is bypassable by a modified client. It
// protects honest users' photos; it is not a server-side guarantee. A
// server-side metadata scan of quarantined objects is a future layer.

export type ImageKind = "jpeg" | "png" | "webp";

const MIME: Record<ImageKind, string> = {
  jpeg: "image/jpeg",
  png: "image/png",
  webp: "image/webp",
};

const PNG_SIGNATURE = [137, 80, 78, 71, 13, 10, 26, 10];

/** Detect an image kind from magic bytes, never from the declared type. */
export function detectImageKind(bytes: Uint8Array): ImageKind | null {
  if (bytes.length >= 3 && bytes[0] === 0xff && bytes[1] === 0xd8 && bytes[2] === 0xff)
    return "jpeg";
  if (
    bytes.length >= 8 &&
    PNG_SIGNATURE.every((value, index) => bytes[index] === value)
  )
    return "png";
  if (
    bytes.length >= 12 &&
    bytes[0] === 0x52 && // R
    bytes[1] === 0x49 && // I
    bytes[2] === 0x46 && // F
    bytes[3] === 0x46 && // F
    bytes[8] === 0x57 && // W
    bytes[9] === 0x45 && // E
    bytes[10] === 0x42 && // B
    bytes[11] === 0x50 // P
  )
    return "webp";
  return null;
}

function concat(parts: Uint8Array[]): Uint8Array {
  const total = parts.reduce((sum, part) => sum + part.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}

// ---------------------------------------------------------------- JPEG ----

// APP1 (EXIF + XMP), APP12 (Ducky / camera info), APP13 (Photoshop IRB,
// may embed IPTC/EXIF) and COM (free-text comment) segments.
const JPEG_DROP_MARKERS = new Set([0xe1, 0xec, 0xed, 0xfe]);

type JpegSegment = {
  marker: number;
  /** Offset of the 0xff marker prefix. */
  start: number;
  /** Offset just past this segment (for SOS: just past its header). */
  headerEnd: number;
  /** Payload bounds for length-prefixed segments. */
  payloadStart: number;
  payloadEnd: number;
};

/**
 * Walk JPEG segments. After an SOS header, entropy-coded data runs until
 * the next real marker (0xff00 is a stuffed data byte, 0xffd0-0xffd7 are
 * restart markers); progressive files interleave further segments there,
 * so scanning continues instead of copying the tail blindly.
 */
function* jpegSegments(bytes: Uint8Array): Generator<JpegSegment> {
  let pos = 2; // past SOI
  while (pos < bytes.length) {
    if (bytes[pos] !== 0xff) throw Error("Malformed JPEG: expected marker");
    let markerAt = pos;
    while (markerAt < bytes.length && bytes[markerAt] === 0xff) markerAt++;
    if (markerAt >= bytes.length) throw Error("Malformed JPEG: truncated marker");
    const marker = bytes[markerAt];
    const start = markerAt - 1;
    if (marker === 0xd9) {
      // EOI
      yield { marker, start, headerEnd: markerAt + 1, payloadStart: markerAt + 1, payloadEnd: markerAt + 1 };
      return;
    }
    if (marker === 0x01 || (marker >= 0xd0 && marker <= 0xd8)) {
      yield { marker, start, headerEnd: markerAt + 1, payloadStart: markerAt + 1, payloadEnd: markerAt + 1 };
      pos = markerAt + 1;
      continue;
    }
    if (markerAt + 3 > bytes.length) throw Error("Malformed JPEG: truncated segment");
    const length = (bytes[markerAt + 1] << 8) | bytes[markerAt + 2];
    if (length < 2 || markerAt + 1 + length > bytes.length)
      throw Error("Malformed JPEG: segment length out of bounds");
    const headerEnd = markerAt + 1 + length;
    yield {
      marker,
      start,
      headerEnd,
      payloadStart: markerAt + 3,
      payloadEnd: headerEnd,
    };
    pos = headerEnd;
    if (marker === 0xda) {
      // SOS: skip entropy-coded data up to the next real marker.
      let scan = pos;
      while (scan < bytes.length) {
        if (bytes[scan] !== 0xff) {
          scan++;
          continue;
        }
        const next = bytes[scan + 1];
        if (next === undefined) throw Error("Malformed JPEG: truncated scan data");
        if (next === 0x00 || (next >= 0xd0 && next <= 0xd7)) {
          scan += 2;
          continue;
        }
        break;
      }
      if (scan >= bytes.length) throw Error("Malformed JPEG: missing end of image");
      // The entropy data belongs to this SOS segment; expose it by
      // extending the yielded segment is not possible after the fact, so
      // the caller re-derives it. We instead emit a synthetic segment.
      yield { marker: 0xda, start: pos, headerEnd: scan, payloadStart: pos, payloadEnd: scan };
      pos = scan;
    }
  }
  throw Error("Malformed JPEG: missing end of image");
}

/**
 * Remove EXIF/XMP (APP1), APP12, APP13 and COM segments from a JPEG,
 * preserving all image data. Non-JPEG input is returned as a copy
 * unchanged; a malformed JPEG throws (fail closed).
 */
export function stripJpegMetadata(bytes: Uint8Array): Uint8Array {
  if (detectImageKind(bytes) !== "jpeg") return bytes.slice();
  const parts: Uint8Array[] = [bytes.subarray(0, 2)];
  let sawSos = false;
  for (const segment of jpegSegments(bytes)) {
    if (segment.marker === 0xda && segment.start === segment.payloadStart && sawSos) {
      // Synthetic entropy-data segment following an SOS header.
      parts.push(bytes.subarray(segment.start, segment.headerEnd));
      continue;
    }
    if (segment.marker === 0xda) sawSos = true;
    if (JPEG_DROP_MARKERS.has(segment.marker)) continue;
    parts.push(bytes.subarray(segment.start, segment.headerEnd));
    if (segment.marker === 0xd9) break;
  }
  if (!sawSos) throw Error("Malformed JPEG: no image scan data");
  return concat(parts);
}

/** EXIF orientation (1-8) from a JPEG APP1 segment, or null. */
export function readJpegOrientation(bytes: Uint8Array): number | null {
  if (detectImageKind(bytes) !== "jpeg") return null;
  try {
    for (const segment of jpegSegments(bytes)) {
      if (segment.marker === 0xda || segment.marker === 0xd9) break;
      if (segment.marker !== 0xe1) continue;
      const p = segment.payloadStart;
      // "Exif\0\0"
      if (
        bytes[p] !== 0x45 || bytes[p + 1] !== 0x78 || bytes[p + 2] !== 0x69 ||
        bytes[p + 3] !== 0x66 || bytes[p + 4] !== 0 || bytes[p + 5] !== 0
      )
        continue;
      const tiff = p + 6;
      const little = bytes[tiff] === 0x49 && bytes[tiff + 1] === 0x49;
      const big = bytes[tiff] === 0x4d && bytes[tiff + 1] === 0x4d;
      if (!little && !big) return null;
      const u16 = (at: number) =>
        little ? bytes[at] | (bytes[at + 1] << 8) : (bytes[at] << 8) | bytes[at + 1];
      const u32 = (at: number) =>
        (little
          ? bytes[at] | (bytes[at + 1] << 8) | (bytes[at + 2] << 16) | (bytes[at + 3] << 24)
          : (bytes[at] << 24) | (bytes[at + 1] << 16) | (bytes[at + 2] << 8) | bytes[at + 3]) >>> 0;
      if (tiff + 8 > segment.payloadEnd || u16(tiff + 2) !== 42) return null;
      const ifd = tiff + u32(tiff + 4);
      if (ifd + 2 > segment.payloadEnd) return null;
      const entries = u16(ifd);
      for (let i = 0; i < entries; i++) {
        const entry = ifd + 2 + i * 12;
        if (entry + 12 > segment.payloadEnd) return null;
        if (u16(entry) === 0x0112) {
          // Orientation, SHORT, count 1: value sits in the first 2 bytes.
          const value = u16(entry + 8);
          return value >= 1 && value <= 8 ? value : null;
        }
      }
      return null;
    }
  } catch {
    return null;
  }
  return null;
}

// ----------------------------------------------------------------- PNG ----

const PNG_DROP_CHUNKS = new Set(["eXIf", "tEXt", "iTXt", "zTXt", "tIME"]);

function pngChunks(bytes: Uint8Array): { type: string; start: number; end: number }[] {
  const chunks: { type: string; start: number; end: number }[] = [];
  let pos = 8;
  while (pos < bytes.length) {
    if (pos + 8 > bytes.length) throw Error("Malformed PNG: truncated chunk");
    const length =
      ((bytes[pos] << 24) | (bytes[pos + 1] << 16) | (bytes[pos + 2] << 8) | bytes[pos + 3]) >>> 0;
    const type = String.fromCharCode(bytes[pos + 4], bytes[pos + 5], bytes[pos + 6], bytes[pos + 7]);
    const end = pos + 12 + length;
    if (end > bytes.length) throw Error("Malformed PNG: chunk length out of bounds");
    chunks.push({ type, start: pos, end });
    pos = end;
    if (type === "IEND") return chunks;
  }
  throw Error("Malformed PNG: missing IEND");
}

/**
 * Remove eXIf and text/time chunks (tEXt/iTXt/zTXt can carry XMP or GPS
 * text) from a PNG. Anything after IEND is dropped. Non-PNG input is
 * returned as a copy unchanged; a malformed PNG throws.
 */
export function stripPngMetadata(bytes: Uint8Array): Uint8Array {
  if (detectImageKind(bytes) !== "png") return bytes.slice();
  const parts: Uint8Array[] = [bytes.subarray(0, 8)];
  for (const chunk of pngChunks(bytes)) {
    if (PNG_DROP_CHUNKS.has(chunk.type)) continue;
    parts.push(bytes.subarray(chunk.start, chunk.end));
  }
  return concat(parts);
}

// ---------------------------------------------------------------- WebP ----

const WEBP_DROP_CHUNKS = new Set(["EXIF", "XMP "]);

/** Remove EXIF/XMP chunks from a WebP (RIFF) file. */
export function stripWebpMetadata(bytes: Uint8Array): Uint8Array {
  if (detectImageKind(bytes) !== "webp") return bytes.slice();
  const parts: Uint8Array[] = [];
  let pos = 12;
  while (pos + 8 <= bytes.length) {
    const type = String.fromCharCode(bytes[pos], bytes[pos + 1], bytes[pos + 2], bytes[pos + 3]);
    const length =
      (bytes[pos + 4] | (bytes[pos + 5] << 8) | (bytes[pos + 6] << 16) | (bytes[pos + 7] << 24)) >>> 0;
    const end = pos + 8 + length + (length % 2);
    if (end > bytes.length) throw Error("Malformed WebP: chunk length out of bounds");
    if (!WEBP_DROP_CHUNKS.has(type)) {
      const chunk = bytes.slice(pos, end);
      if (type === "VP8X" && chunk.length > 8) chunk[8] &= ~0x0c; // clear EXIF/XMP feature bits
      parts.push(chunk);
    }
    pos = end;
  }
  const body = concat(parts);
  const out = new Uint8Array(12 + body.length);
  out.set(bytes.subarray(0, 12), 0);
  const riffSize = 4 + body.length;
  out[4] = riffSize & 0xff;
  out[5] = (riffSize >> 8) & 0xff;
  out[6] = (riffSize >> 16) & 0xff;
  out[7] = (riffSize >> 24) & 0xff;
  out.set(body, 12);
  return out;
}

// ------------------------------------------------------------- detector ----

/**
 * True when the bytes carry EXIF/XMP/text metadata that could contain
 * GPS or other location data. Segment/chunk aware, so image data that
 * merely contains those byte patterns does not count.
 */
export function hasExifOrGpsMetadata(bytes: Uint8Array): boolean {
  const kind = detectImageKind(bytes);
  try {
    if (kind === "jpeg") {
      for (const segment of jpegSegments(bytes)) {
        if (segment.marker === 0xd9) break;
        if (JPEG_DROP_MARKERS.has(segment.marker)) return true;
      }
      return false;
    }
    if (kind === "png") return pngChunks(bytes).some((chunk) => PNG_DROP_CHUNKS.has(chunk.type));
    if (kind === "webp") {
      let pos = 12;
      while (pos + 8 <= bytes.length) {
        const type = String.fromCharCode(bytes[pos], bytes[pos + 1], bytes[pos + 2], bytes[pos + 3]);
        if (WEBP_DROP_CHUNKS.has(type)) return true;
        const length =
          (bytes[pos + 4] | (bytes[pos + 5] << 8) | (bytes[pos + 6] << 16) | (bytes[pos + 7] << 24)) >>> 0;
        pos += 8 + length + (length % 2);
      }
      return false;
    }
  } catch {
    // Unparseable image bytes cannot be proven clean.
    return true;
  }
  return false;
}

export function stripImageBytes(bytes: Uint8Array, kind: ImageKind): Uint8Array {
  const stripped =
    kind === "jpeg"
      ? stripJpegMetadata(bytes)
      : kind === "png"
        ? stripPngMetadata(bytes)
        : stripWebpMetadata(bytes);
  if (hasExifOrGpsMetadata(stripped))
    throw Error("Image metadata could not be fully removed");
  return stripped;
}

// ------------------------------------------------------------ file level ----

// Above this, canvas re-encode risks memory failure on low-end devices;
// byte stripping still removes the metadata.
const CANVAS_MAX_PIXELS = 100_000_000;

async function canvasReencode(file: File, kind: ImageKind): Promise<File | null> {
  if (
    typeof createImageBitmap !== "function" ||
    typeof document === "undefined"
  )
    return null;
  let bitmap: ImageBitmap | null = null;
  try {
    // imageOrientation 'from-image' bakes EXIF orientation into the
    // pixels, so dropping the EXIF segment does not rotate the photo.
    bitmap = await createImageBitmap(file, { imageOrientation: "from-image" });
    if (!bitmap.width || !bitmap.height || bitmap.width * bitmap.height > CANVAS_MAX_PIXELS)
      return null;
    const canvas = document.createElement("canvas");
    canvas.width = bitmap.width;
    canvas.height = bitmap.height;
    const context = canvas.getContext("2d");
    if (!context) return null;
    context.drawImage(bitmap, 0, 0);
    const blob = await new Promise<Blob | null>((resolve) =>
      canvas.toBlob(resolve, MIME[kind], kind === "png" ? undefined : 0.92),
    );
    if (!blob || blob.size < 1) return null;
    const bytes = new Uint8Array(await blob.arrayBuffer());
    const outKind = detectImageKind(bytes);
    if (!outKind) return null;
    // A fresh encode carries no EXIF; verify, and byte-strip if a
    // browser ever embeds metadata anyway.
    const clean = hasExifOrGpsMetadata(bytes) ? stripImageBytes(bytes, outKind) : bytes;
    return new File([clean as BlobPart], file.name, {
      type: MIME[outKind],
      lastModified: file.lastModified,
    });
  } catch {
    return null;
  } finally {
    bitmap?.close?.();
  }
}

/**
 * Return a metadata-free copy of an image file for upload.
 *
 * JPEG/PNG/WebP (detected by magic bytes, so a photo renamed to .pdf is
 * still stripped) are re-encoded through a canvas when possible, which
 * bakes EXIF orientation and drops all metadata; otherwise the metadata
 * segments/chunks are removed at the byte level, preserving name/type.
 * Non-image files are returned unchanged. If an image cannot be
 * stripped by either route this throws — fail closed rather than upload
 * an unstripped photo.
 */
export async function stripImageMetadata(file: File): Promise<File> {
  const head = new Uint8Array(await file.slice(0, 12).arrayBuffer());
  const kind = detectImageKind(head);
  if (!kind) {
    if (["image/jpeg", "image/png", "image/webp"].includes(file.type))
      throw Error(
        "This image could not be verified as a valid JPG, PNG or WebP file, so it was not uploaded.",
      );
    return file;
  }
  const reencoded = await canvasReencode(file, kind);
  if (reencoded) return reencoded;
  try {
    const bytes = new Uint8Array(await file.arrayBuffer());
    const stripped = stripImageBytes(bytes, kind);
    return new File([stripped as BlobPart], file.name, {
      type: MIME[kind],
      lastModified: file.lastModified,
    });
  } catch (error) {
    throw Error(
      `Photo metadata (including any GPS location) could not be removed, so the file was not uploaded. ${friendlyError(error) || ""}`.trim(),
    );
  }
}
