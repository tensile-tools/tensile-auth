// Bounded body reads: no body the SDK reads is buffered past a limit.

/** The largest body the SDK reads into memory: 1 MiB. */
export const maxBody = 1 << 20

/** A body larger than the limit. The reader was cancelled when the total passed it. */
export class BodyTooLargeError extends RangeError {
  constructor(limit: number) {
    super(`body is larger than ${limit} bytes`)
    this.name = 'BodyTooLargeError'
  }
}

/**
 * Reads a request's or response's body into bytes, at most `limit` of
 * them. A `Content-Length` over the limit is refused before any byte is
 * read; otherwise the stream is read chunk by chunk and its reader is
 * cancelled as soon as the total passes the limit. Bytes are counted, not
 * characters.
 */
export async function readBytes(msg: Request | Response, limit = maxBody): Promise<Uint8Array<ArrayBuffer>> {
  const declared = msg.headers.get('content-length')
  if (declared !== null && Number(declared) > limit) {
    await msg.body?.cancel().catch(() => {})
    throw new BodyTooLargeError(limit)
  }
  if (!msg.body) return new Uint8Array(0)
  const reader = msg.body.getReader()
  const chunks: Uint8Array[] = []
  let total = 0
  for (;;) {
    const { done, value } = await reader.read()
    if (done) break
    total += value.byteLength
    if (total > limit) {
      await reader.cancel(new BodyTooLargeError(limit)).catch(() => {})
      throw new BodyTooLargeError(limit)
    }
    chunks.push(value)
  }
  const out = new Uint8Array(total)
  let at = 0
  for (const c of chunks) {
    out.set(c, at)
    at += c.byteLength
  }
  return out
}

/** Reads a body as UTF-8 text, at most `limit` bytes. */
export async function readText(msg: Request | Response, limit = maxBody): Promise<string> {
  return new TextDecoder().decode(await readBytes(msg, limit))
}

/** Reads a body as JSON, at most `limit` bytes. */
export async function readJSON<T>(msg: Request | Response, limit = maxBody): Promise<T> {
  return JSON.parse(await readText(msg, limit)) as T
}
