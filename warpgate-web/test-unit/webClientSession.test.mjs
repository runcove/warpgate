// node --test test-unit/*.test.mjs   (Node 22.18 or later: it imports the .ts module directly)
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { closeReasonText } from '../src/gateway/lib/webClientSession.ts'

test('a session closed because the sign-in ended says so', () => {
    assert.equal(
        closeReasonText({
            phase: 'closed',
            reason: 'login_ended',
            message: null,
        }),
        'This session ended because you signed out or your sign-in ended.',
    )
})
