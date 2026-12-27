// node --test test-unit/*.test.mjs   (Node 22.18 or later: it imports the .ts module directly)
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { bodyBytes } from '../src/admin/status/kubernetesBody.ts'

test('a body is read as base64 and, in older recordings, as a byte array', () => {
    const bytes = Uint8Array.from([123, 125, 255])
    assert.deepEqual(bodyBytes('e33/'), bytes)
    assert.deepEqual(bodyBytes([123, 125, 255]), bytes)
})

test('a missing or empty body has no bytes', () => {
    for (const body of ['', [], null, undefined]) {
        assert.equal(bodyBytes(body).length, 0)
    }
})
