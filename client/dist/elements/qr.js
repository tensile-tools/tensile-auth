// A QR code encoder for the authenticator setup: byte mode, error
// correction level M, versions 1 to 15, and the mask with the lowest
// penalty. It follows the reference algorithm of Project Nayuki's QR Code
// generator (MIT), cut to what an otpauth:// URI needs.
// Error correction codewords per block and blocks, at level M, by version.
const eccPerBlock = [-1, 10, 16, 26, 18, 24, 16, 18, 22, 22, 26, 30, 22, 22, 24, 24];
const blocks = [-1, 1, 1, 1, 2, 2, 4, 4, 4, 5, 5, 5, 8, 9, 9, 10];
const maxVersion = 15;
function rawModules(ver) {
    let n = (16 * ver + 128) * ver + 64;
    if (ver >= 2) {
        const align = Math.floor(ver / 7) + 2;
        n -= (25 * align - 10) * align - 55;
        if (ver >= 7)
            n -= 36;
    }
    return n;
}
const dataCodewords = (ver) => Math.floor(rawModules(ver) / 8) - eccPerBlock[ver] * blocks[ver];
function gfMul(x, y) {
    let z = 0;
    for (let i = 7; i >= 0; i--) {
        z = (z << 1) ^ ((z >>> 7) * 0x11d);
        z ^= ((y >>> i) & 1) * x;
    }
    return z;
}
function divisor(degree) {
    const out = new Array(degree).fill(0);
    out[degree - 1] = 1;
    let root = 1;
    for (let i = 0; i < degree; i++) {
        for (let j = 0; j < degree; j++) {
            out[j] = gfMul(out[j], root);
            if (j + 1 < degree)
                out[j] ^= out[j + 1];
        }
        root = gfMul(root, 0x02);
    }
    return out;
}
function remainder(data, div) {
    const out = new Array(div.length).fill(0);
    for (const b of data) {
        const factor = b ^ out.shift();
        out.push(0);
        div.forEach((c, i) => { out[i] ^= gfMul(c, factor); });
    }
    return out;
}
function alignmentPositions(ver) {
    if (ver === 1)
        return [];
    const n = Math.floor(ver / 7) + 2;
    const step = Math.ceil((ver * 4 + 4) / (n * 2 - 2)) * 2;
    const out = [6];
    for (let pos = ver * 4 + 17 - 7; out.length < n; pos -= step)
        out.splice(1, 0, pos);
    return out;
}
const bit = (x, i) => ((x >>> i) & 1) !== 0;
/** Encodes text as UTF-8 bytes. It throws when the text is too long for version 15. */
export function encodeQR(text) {
    const bytes = [...new TextEncoder().encode(text)];
    let ver = 1;
    for (; ver <= maxVersion; ver++) {
        if (4 + (ver < 10 ? 8 : 16) + bytes.length * 8 <= dataCodewords(ver) * 8)
            break;
    }
    if (ver > maxVersion)
        throw new RangeError('qr: the text is too long');
    // Data bits: byte mode, the count, the bytes, a terminator, and padding.
    const bits = [];
    const put = (v, n) => { for (let i = n - 1; i >= 0; i--)
        bits.push((v >>> i) & 1); };
    put(4, 4);
    put(bytes.length, ver < 10 ? 8 : 16);
    for (const b of bytes)
        put(b, 8);
    const cap = dataCodewords(ver) * 8;
    put(0, Math.min(4, cap - bits.length));
    put(0, (8 - (bits.length % 8)) % 8);
    for (let pad = 0xec; bits.length < cap; pad ^= 0xec ^ 0x11)
        put(pad, 8);
    const data = [];
    for (let i = 0; i < bits.length; i += 8)
        data.push(bits.slice(i, i + 8).reduce((a, b) => (a << 1) | b, 0));
    // Error correction, in blocks, interleaved.
    const nBlocks = blocks[ver];
    const eccLen = eccPerBlock[ver];
    const raw = Math.floor(rawModules(ver) / 8);
    const nShort = nBlocks - (raw % nBlocks);
    const shortLen = Math.floor(raw / nBlocks);
    const div = divisor(eccLen);
    const parts = [];
    for (let i = 0, k = 0; i < nBlocks; i++) {
        const dat = data.slice(k, k + shortLen - eccLen + (i < nShort ? 0 : 1));
        k += dat.length;
        const ecc = remainder(dat, div);
        if (i < nShort)
            dat.push(0);
        parts.push(dat.concat(ecc));
    }
    const codewords = [];
    for (let i = 0; i < parts[0].length; i++) {
        parts.forEach((p, j) => { if (i !== shortLen - eccLen || j >= nShort)
            codewords.push(p[i]); });
    }
    // Function patterns.
    const size = ver * 4 + 17;
    const dark = Array.from({ length: size }, () => new Array(size).fill(false));
    const fixed = Array.from({ length: size }, () => new Array(size).fill(false));
    const set = (x, y, on) => { dark[y][x] = on; fixed[y][x] = true; };
    for (let i = 0; i < size; i++) {
        set(6, i, i % 2 === 0);
        set(i, 6, i % 2 === 0);
    }
    for (const [cx, cy] of [[3, 3], [size - 4, 3], [3, size - 4]]) {
        for (let dy = -4; dy <= 4; dy++) {
            for (let dx = -4; dx <= 4; dx++) {
                const d = Math.max(Math.abs(dx), Math.abs(dy));
                const x = cx + dx, y = cy + dy;
                if (x >= 0 && x < size && y >= 0 && y < size)
                    set(x, y, d !== 2 && d !== 4);
            }
        }
    }
    const al = alignmentPositions(ver);
    al.forEach((ax, i) => al.forEach((ay, j) => {
        if ((i === 0 && j === 0) || (i === 0 && j === al.length - 1) || (i === al.length - 1 && j === 0))
            return;
        for (let dy = -2; dy <= 2; dy++)
            for (let dx = -2; dx <= 2; dx++)
                set(ax + dx, ay + dy, Math.max(Math.abs(dx), Math.abs(dy)) !== 1);
    }));
    const format = (mask) => {
        const d = mask; // level M is 0b00
        let rem = d;
        for (let i = 0; i < 10; i++)
            rem = (rem << 1) ^ ((rem >>> 9) * 0x537);
        const b = ((d << 10) | rem) ^ 0x5412;
        for (let i = 0; i <= 5; i++)
            set(8, i, bit(b, i));
        set(8, 7, bit(b, 6));
        set(8, 8, bit(b, 7));
        set(7, 8, bit(b, 8));
        for (let i = 9; i < 15; i++)
            set(14 - i, 8, bit(b, i));
        for (let i = 0; i < 8; i++)
            set(size - 1 - i, 8, bit(b, i));
        for (let i = 8; i < 15; i++)
            set(8, size - 15 + i, bit(b, i));
        set(8, size - 8, true);
    };
    format(0);
    if (ver >= 7) {
        let rem = ver;
        for (let i = 0; i < 12; i++)
            rem = (rem << 1) ^ ((rem >>> 11) * 0x1f25);
        const b = (ver << 12) | rem;
        for (let i = 0; i < 18; i++) {
            const a = size - 11 + (i % 3), c = Math.floor(i / 3);
            set(a, c, bit(b, i));
            set(c, a, bit(b, i));
        }
    }
    // Codewords, in the zigzag.
    let i = 0;
    for (let right = size - 1; right >= 1; right -= 2) {
        if (right === 6)
            right = 5;
        for (let vert = 0; vert < size; vert++) {
            for (let j = 0; j < 2; j++) {
                const x = right - j;
                const y = ((right + 1) & 2) === 0 ? size - 1 - vert : vert;
                if (!fixed[y][x] && i < codewords.length * 8) {
                    dark[y][x] = bit(codewords[i >>> 3], 7 - (i & 7));
                    i++;
                }
            }
        }
    }
    // The mask with the lowest penalty.
    const flip = (mask) => {
        for (let y = 0; y < size; y++) {
            for (let x = 0; x < size; x++) {
                if (fixed[y][x])
                    continue;
                let inv;
                switch (mask) {
                    case 0:
                        inv = (x + y) % 2 === 0;
                        break;
                    case 1:
                        inv = y % 2 === 0;
                        break;
                    case 2:
                        inv = x % 3 === 0;
                        break;
                    case 3:
                        inv = (x + y) % 3 === 0;
                        break;
                    case 4:
                        inv = (Math.floor(x / 3) + Math.floor(y / 2)) % 2 === 0;
                        break;
                    case 5:
                        inv = ((x * y) % 2) + ((x * y) % 3) === 0;
                        break;
                    case 6:
                        inv = (((x * y) % 2) + ((x * y) % 3)) % 2 === 0;
                        break;
                    default: inv = (((x + y) % 2) + ((x * y) % 3)) % 2 === 0;
                }
                if (inv)
                    dark[y][x] = !dark[y][x];
            }
        }
    };
    let best = 0;
    let min = Infinity;
    for (let m = 0; m < 8; m++) {
        flip(m);
        format(m);
        const p = penalty(dark, size);
        if (p < min) {
            min = p;
            best = m;
        }
        flip(m);
    }
    flip(best);
    format(best);
    return { size, dark };
}
function penalty(m, size) {
    let score = 0;
    const addHistory = (len, h) => {
        if (h[0] === 0)
            len += size;
        h.pop();
        h.unshift(len);
    };
    const count = (h) => {
        const n = h[1];
        const core = n > 0 && h[2] === n && h[3] === n * 3 && h[4] === n && h[5] === n;
        return (core && h[0] >= n * 4 && h[6] >= n ? 1 : 0) + (core && h[6] >= n * 4 && h[0] >= n ? 1 : 0);
    };
    const line = (get) => {
        let color = false;
        let run = 0;
        const h = [0, 0, 0, 0, 0, 0, 0];
        for (let i = 0; i < size; i++) {
            if (get(i) === color) {
                run++;
                if (run === 5)
                    score += 3;
                else if (run > 5)
                    score++;
            }
            else {
                addHistory(run, h);
                if (!color)
                    score += count(h) * 40;
                color = get(i);
                run = 1;
            }
        }
        if (color) {
            addHistory(run, h);
            run = 0;
        }
        run += size;
        addHistory(run, h);
        score += count(h) * 40;
    };
    for (let y = 0; y < size; y++)
        line(x => m[y][x]);
    for (let x = 0; x < size; x++)
        line(y => m[y][x]);
    let darkCount = 0;
    for (let y = 0; y < size; y++) {
        for (let x = 0; x < size; x++) {
            if (m[y][x])
                darkCount++;
            if (y < size - 1 && x < size - 1) {
                const c = m[y][x];
                if (c === m[y][x + 1] && c === m[y + 1][x] && c === m[y + 1][x + 1])
                    score += 3;
            }
        }
    }
    const total = size * size;
    score += (Math.ceil(Math.abs(darkCount * 20 - total * 10) / total) - 1) * 10;
    return score;
}
/** Draws q as one SVG path, one unit per module, with a 4-module quiet zone. */
export function qrPath(q) {
    let d = '';
    q.dark.forEach((row, y) => row.forEach((on, x) => { if (on)
        d += `M${x + 4} ${y + 4}h1v1h-1z`; }));
    return d;
}
