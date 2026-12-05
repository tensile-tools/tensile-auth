/** A QR code: `size` modules square, `dark[y][x]` true for a dark module. */
export interface QR {
    size: number;
    dark: boolean[][];
}
/** Encodes text as UTF-8 bytes. It throws when the text is too long for version 15. */
export declare function encodeQR(text: string): QR;
/** Draws q as one SVG path, one unit per module, with a 4-module quiet zone. */
export declare function qrPath(q: QR): string;
