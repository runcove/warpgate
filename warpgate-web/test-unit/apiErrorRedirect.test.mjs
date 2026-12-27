// node --test test-unit/*.test.mjs   (Node 22.18 or later: it imports the .ts module directly)
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { apiErrorRedirectMiddleware } from '../src/common/apiErrorRedirect.ts'

async function redirectFor(hash, path, status = 401) {
    let target
    globalThis.location = { pathname: '/@warpgate', hash }
    globalThis.window = {
        location: {
            assign: url => {
                target = url
            },
        },
    }
    await apiErrorRedirectMiddleware.post({
        url: `/@warpgate/api${path}`,
        response: new Response(null, { status }),
    })
    return target
}

test('a signed-out approval page goes to login and back to its request', async () => {
    const login = '/@warpgate#/login?next=%2F%40warpgate%23%2Flogin%2Fabc'
    for (const path of [
        '/auth/state/abc',
        '/auth/state/abc/approve',
        '/auth/state/abc/reject',
    ]) {
        assert.equal(await redirectFor('#/login/abc', path), login)
    }
})

test("the login page's own 401s stay on the login page", async () => {
    for (const hash of ['#/login', '#/login?next=%2Fx', '#/login/']) {
        for (const path of [
            '/auth/login',
            '/auth/otp',
            '/auth/state',
            '/info',
        ]) {
            assert.equal(await redirectFor(hash, path), undefined)
        }
    }
})

test('other statuses never redirect, other pages still do on a 401', async () => {
    assert.equal(
        await redirectFor('#/login/abc', '/auth/state/abc/approve', 409),
        undefined,
    )
    assert.equal(
        await redirectFor('#/profile', '/profile'),
        '/@warpgate#/login?next=%2F%40warpgate%23%2Fprofile',
    )
})
