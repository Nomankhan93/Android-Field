import assert from 'node:assert/strict';
import { readFileSync, writeFileSync, mkdtempSync, rmSync } from 'node:fs';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import ts from 'typescript';

// Same pattern as scripts/test-area-picker.mjs: transpile the TS lib and
// import it in Node.
const dir = mkdtempSync(resolve('.exif-test-'));
let count = 0;
function test(name, fn) {
  return Promise.resolve()
    .then(fn)
    .then(() => {
      count++;
      console.log('PASS ' + name);
    });
}

const bytes = (...parts) =>
  Uint8Array.from(parts.flatMap((part) => (typeof part === 'string' ? [...part].map((c) => c.charCodeAt(0)) : [...part])));
const contains = (haystack, needle) => {
  const n = typeof needle === 'string' ? bytes(needle) : needle;
  outer: for (let i = 0; i + n.length <= haystack.length; i++) {
    for (let j = 0; j < n.length; j++) if (haystack[i + j] !== n[j]) continue outer;
    return true;
  }
  return false;
};
const jpegSegment = (marker, payload) =>
  bytes([0xff, marker, (payload.length + 2) >> 8, (payload.length + 2) & 0xff], payload);

// Synthetic JPEG: JFIF APP0, EXIF APP1 (orientation 6 + GPS IFD pointer +
// GPS tag bytes), XMP APP1, APP12, APP13, COM, DQT, SOF0, SOS + entropy
// data with a stuffed 0xff00 and a restart marker, EOI.
function syntheticJpeg() {
  const tiff = bytes(
    'II', [42, 0], [8, 0, 0, 0], // little-endian TIFF, IFD0 at offset 8
    [2, 0], // 2 entries
    [0x12, 0x01, 3, 0, 1, 0, 0, 0, 6, 0, 0, 0], // Orientation = 6
    [0x25, 0x88, 4, 0, 1, 0, 0, 0, 38, 0, 0, 0], // GPS IFD pointer -> offset 38
    [0, 0, 0, 0],
    [2, 0],
    [0x00, 0x00, 1, 0, 4, 0, 0, 0, 2, 3, 0, 0], // GPSVersionID
    [0x02, 0x00, 5, 0, 3, 0, 0, 0, 68, 0, 0, 0], // GPSLatitude -> rationals
    [0, 0, 0, 0],
    'GPS-LAT-28.6139-LON-77.2090',
  );
  return bytes(
    [0xff, 0xd8],
    jpegSegment(0xe0, bytes('JFIF\0', [1, 1, 0, 0, 1, 0, 1, 0, 0])),
    jpegSegment(0xe1, bytes('Exif\0\0', tiff)),
    jpegSegment(0xe1, bytes('http://ns.adobe.com/xap/1.0/\0<x:xmpmeta>GPS</x:xmpmeta>')),
    jpegSegment(0xec, bytes('Ducky\0camera-serial')),
    jpegSegment(0xed, bytes('Photoshop 3.0\0IPTC-GPS')),
    jpegSegment(0xfe, bytes('shot at GPS-LAT-28.6139')),
    jpegSegment(0xdb, bytes([0], new Array(64).fill(16))), // DQT
    jpegSegment(0xc0, bytes([8, 0, 2, 0, 2, 1, 1, 0x11, 0])), // SOF0 2x2
    jpegSegment(0xda, bytes([1, 1, 0, 0, 63, 0])), // SOS header
    [0x12, 0x34, 0xff, 0x00, 0x56, 0xff, 0xd0, 0x78, 0x9a], // entropy
    [0xff, 0xd9],
  );
}

const crcTable = Array.from({ length: 256 }, (_, n) => {
  let c = n;
  for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
  return c >>> 0;
});
const crc32 = (data) => {
  let c = 0xffffffff;
  for (const b of data) c = crcTable[(c ^ b) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
};
const pngChunk = (type, payload) => {
  const body = bytes(type, payload);
  const crc = crc32(body);
  return bytes(
    [(payload.length >>> 24) & 0xff, (payload.length >>> 16) & 0xff, (payload.length >>> 8) & 0xff, payload.length & 0xff],
    body,
    [(crc >>> 24) & 0xff, (crc >>> 16) & 0xff, (crc >>> 8) & 0xff, crc & 0xff],
  );
};
function syntheticPng() {
  return bytes(
    [137, 80, 78, 71, 13, 10, 26, 10],
    pngChunk('IHDR', bytes([0, 0, 0, 1, 0, 0, 0, 1, 8, 2, 0, 0, 0])),
    pngChunk('tEXt', bytes('GPS\0GPS-LAT-28.6139')),
    pngChunk('eXIf', bytes('II', [42, 0], 'GPS-LAT-28.6139')),
    pngChunk('iTXt', bytes('XML:com.adobe.xmp\0\0\0\0\0<xmp>GPS</xmp>')),
    pngChunk('zTXt', bytes('Comment\0\0', [0x78, 0x9c, 1, 2, 3])),
    pngChunk('tIME', bytes([0x07, 0xe8, 1, 1, 0, 0, 0])),
    pngChunk('IDAT', bytes([0x78, 0x9c, 0x63, 0x60, 0x60, 0x60, 0, 0, 0, 4, 0, 1])),
    pngChunk('IEND', bytes()),
    bytes('TRAILING-GPS-JUNK'),
  );
}

function syntheticWebp() {
  const chunk = (type, payload) =>
    bytes(type, [payload.length & 0xff, 0, 0, 0], payload, payload.length % 2 ? [0] : []);
  const body = bytes(
    'WEBP',
    chunk('VP8X', bytes([0x0c, 0, 0, 0, 0, 0, 0, 0, 0, 0])), // EXIF+XMP flags
    chunk('EXIF', bytes('II', [42, 0], 'GPS-LAT-28.6139')),
    chunk('XMP ', bytes('<xmp>GPS</xmp>')),
    chunk('VP8 ', bytes([0x10, 0x20, 0x30, 0x40])),
  );
  return bytes('RIFF', [(body.length) & 0xff, (body.length >> 8) & 0xff, 0, 0], body);
}

try {
  const code = ts.transpileModule(readFileSync('src/lib/exifStrip.ts', 'utf8'), {
    compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 },
  }).outputText;
  writeFileSync(dir + '/exifStrip.mjs', code.replace('./observability.ts', './observability.mjs'));
  writeFileSync(dir + '/observability.mjs', ts.transpileModule(readFileSync('src/lib/observability.ts', 'utf8'), {
    compilerOptions: { module: ts.ModuleKind.ES2022, target: ts.ScriptTarget.ES2022 },
  }).outputText);
  const h = await import(pathToFileURL(dir + '/exifStrip.mjs'));

  const jpeg = syntheticJpeg();
  await test('jpeg detector + orientation read before strip', () => {
    assert.equal(h.hasExifOrGpsMetadata(jpeg), true);
    assert.equal(h.readJpegOrientation(jpeg), 6);
    assert(contains(jpeg, 'GPS-LAT-28.6139'));
  });
  await test('jpeg strip removes EXIF/XMP/APP12/APP13/COM, keeps image data', () => {
    const out = h.stripJpegMetadata(jpeg);
    assert.equal(h.hasExifOrGpsMetadata(out), false);
    assert.equal(h.readJpegOrientation(out), null);
    for (const marker of ['Exif', 'GPS', 'xmpmeta', 'Ducky', 'Photoshop', 'camera-serial', 'shot at'])
      assert(!contains(out, marker), marker + ' survived');
    assert.deepEqual([...out.subarray(0, 2)], [0xff, 0xd8]); // SOI
    assert(contains(out, 'JFIF')); // APP0 kept
    assert(contains(out, bytes([0xff, 0xdb]))); // DQT kept
    assert(contains(out, bytes([0xff, 0xc0]))); // SOF0 kept
    assert(contains(out, bytes([0xff, 0xda]))); // SOS kept
    assert(contains(out, bytes([0x12, 0x34, 0xff, 0x00, 0x56, 0xff, 0xd0, 0x78, 0x9a]))); // entropy verbatim
    assert.deepEqual([...out.subarray(out.length - 2)], [0xff, 0xd9]); // EOI
    assert(out.length < jpeg.length);
  });
  await test('jpeg strip is idempotent', () => {
    const once = h.stripJpegMetadata(jpeg);
    assert.deepEqual(h.stripJpegMetadata(once), once);
  });

  const png = syntheticPng();
  await test('png strip removes eXIf/text/time chunks and trailing junk', () => {
    assert.equal(h.hasExifOrGpsMetadata(png), true);
    const out = h.stripPngMetadata(png);
    assert.equal(h.hasExifOrGpsMetadata(out), false);
    for (const marker of ['eXIf', 'tEXt', 'iTXt', 'zTXt', 'tIME', 'GPS', 'TRAILING'])
      assert(!contains(out, marker), marker + ' survived');
    assert.deepEqual([...out.subarray(0, 8)], [137, 80, 78, 71, 13, 10, 26, 10]);
    for (const kept of ['IHDR', 'IDAT', 'IEND']) assert(contains(out, kept), kept + ' lost');
  });

  const webp = syntheticWebp();
  await test('webp strip removes EXIF/XMP chunks and clears VP8X flags', () => {
    assert.equal(h.hasExifOrGpsMetadata(webp), true);
    const out = h.stripWebpMetadata(webp);
    assert.equal(h.hasExifOrGpsMetadata(out), false);
    assert(!contains(out, 'GPS'));
    assert(contains(out, 'VP8 '));
    assert.equal(out[20] & 0x0c, 0); // VP8X flags byte
    const riffSize = out[4] | (out[5] << 8) | (out[6] << 16) | (out[7] << 24);
    assert.equal(riffSize, out.length - 8);
  });

  await test('non-image bytes unchanged at byte level', () => {
    const pdf = bytes('%PDF-1.7\nExif GPS inside a document\n%%EOF');
    assert.deepEqual(h.stripJpegMetadata(pdf), pdf);
    assert.deepEqual(h.stripPngMetadata(pdf), pdf);
    assert.deepEqual(h.stripWebpMetadata(pdf), pdf);
    assert.equal(h.hasExifOrGpsMetadata(pdf), false);
    assert.equal(h.readJpegOrientation(pdf), null);
  });
  await test('malformed image bytes throw instead of passing through', () => {
    assert.throws(() => h.stripJpegMetadata(bytes([0xff, 0xd8, 0xff, 0xe1, 0xff, 0xff, 1, 2])));
    assert.throws(() => h.stripPngMetadata(bytes([137, 80, 78, 71, 13, 10, 26, 10, 0, 0])));
  });

  await test('stripImageMetadata: non-image file returned unchanged', async () => {
    const pdf = new File(['%PDF-1.7 fake'], 'doc.pdf', { type: 'application/pdf' });
    assert.equal(await h.stripImageMetadata(pdf), pdf);
  });
  await test('stripImageMetadata: jpeg file byte-stripped without canvas (Node)', async () => {
    const file = new File([jpeg], 'photo.jpg', { type: 'image/jpeg' });
    const out = await h.stripImageMetadata(file);
    assert.equal(out.name, 'photo.jpg');
    assert.equal(out.type, 'image/jpeg');
    const outBytes = new Uint8Array(await out.arrayBuffer());
    assert.equal(h.hasExifOrGpsMetadata(outBytes), false);
    assert.equal(out.size, outBytes.length);
    assert(out.size < file.size);
  });
  await test('stripImageMetadata: photo renamed to .pdf is still stripped by magic bytes', async () => {
    const file = new File([jpeg], 'scan.pdf', { type: 'application/pdf' });
    const out = await h.stripImageMetadata(file);
    assert.equal(out.type, 'image/jpeg');
    assert.equal(h.hasExifOrGpsMetadata(new Uint8Array(await out.arrayBuffer())), false);
  });
  await test('stripImageMetadata: declared image with bad magic fails closed', async () => {
    const file = new File(['not really a jpeg'], 'photo.jpg', { type: 'image/jpeg' });
    await assert.rejects(() => h.stripImageMetadata(file), /not uploaded/);
  });

  await test('attendance workspace sends no coordinates to an external map', () => {
    const source = readFileSync('src/features/workforce/AttendanceWorkspace.tsx', 'utf8');
    assert(!source.includes('openstreetmap'));
    assert(!source.includes('mapLink'));
  });
  await test('every upload path strips before hash/reserve/storage', () => {
    for (const path of [
      'src/features/surveys/fieldAttachments.ts',
      'src/features/volunteers/Documents.tsx',
      'src/features/volunteers/ProfilePhoto.tsx',
      'src/features/organizations/PartnerNgoApplication.tsx',
      'src/features/projects/ProjectDocuments.tsx',
      'src/features/organizations/OrganizationLogo.tsx',
      'src/features/organizations/OrganizationSettings.tsx',
      'src/features/payables/PayablesWorkspace.tsx',
    ]) {
      assert(readFileSync(path, 'utf8').includes('stripImageMetadata'), path + ' not wired');
    }
  });

  console.log(count + ' exif strip scenarios passed');
} finally {
  rmSync(dir, { recursive: true, force: true });
}
