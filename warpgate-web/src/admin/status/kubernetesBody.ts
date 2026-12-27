// A body in a `data.ndjson` line: base64, or a byte array for the response body of
// an older recording
export type StoredBody = string | number[] | null | undefined

export function bodyBytes(body: StoredBody): Uint8Array {
    return typeof body === 'string'
        ? Uint8Array.from(atob(body), c => c.charCodeAt(0))
        : Uint8Array.from(body ?? [])
}
