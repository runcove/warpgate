// node --test test-unit/*.test.mjs   (Node 22.18 or later: it imports the .ts module directly)
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { askThenReconnect, whyGone } from '../src/gateway/lib/reconnect.ts'

function recorder(isGone, isClosed = () => false) {
    const calls = []
    return {
        calls,
        steps: {
            isGone,
            isClosed,
            reconnect: () => calls.push('reconnect'),
            stop: () => calls.push('stop'),
        },
    }
}

async function callsFor(isGone) {
    const { calls, steps } = recorder(isGone)
    await askThenReconnect(steps)
    return calls
}

test('a gone session stops, any other answer reconnects', async () => {
    assert.deepEqual(await callsFor(async () => true), ['stop'])
    assert.deepEqual(await callsFor(async () => false), ['reconnect'])
    assert.deepEqual(await callsFor(undefined), ['reconnect'])
})

test('a question that fails reconnects', async () => {
    const failing = async () => {
        throw new TypeError('fetch failed')
    }
    assert.deepEqual(await callsFor(failing), ['reconnect'])
})

test('a close during the question wins', async () => {
    for (const gone of [true, false]) {
        let closed = false
        let answer
        const { calls, steps } = recorder(
            () => new Promise(resolve => (answer = resolve)),
            () => closed,
        )
        const done = askThenReconnect(steps)
        closed = true
        answer(gone)
        await done
        assert.deepEqual(calls, [])
    }
})

test('which answers for the session mean it is gone', async () => {
    const answering = status => async () => {
        throw Object.assign(new Error(), {
            response: new Response(null, { status }),
        })
    }
    assert.equal(await whyGone(answering(401)), 'login_ended')
    assert.equal(await whyGone(answering(410)), 'login_ended')
    assert.equal(await whyGone(answering(404)), 'not_found')
    assert.equal(await whyGone(answering(403)), null)
    assert.equal(await whyGone(answering(500)), null)
    assert.equal(await whyGone(async () => ({})), null)
    assert.equal(
        await whyGone(async () => {
            throw new TypeError('fetch failed')
        }),
        null,
    )
})
