// node --test test-unit/*.test.mjs   (Node 22.18 or later: it imports the .ts module directly)
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
    claimAutomaticSignIn,
    freshSignInUrl,
} from '../src/gateway/lib/freshSignIn.ts'

test('the sign-in is forced, names the provider and returns to the request', () => {
    const url = new URL(freshSignInUrl('abc', 'my idp&x'), 'https://wg.example')
    assert.equal(url.pathname, '/@warpgate/api/sso/auto-start')
    assert.equal(url.hash, '')
    assert.deepEqual(Object.fromEntries(url.searchParams), {
        force: '1',
        next: '/@warpgate#/login/abc',
        provider: 'my idp&x',
    })
    assert.ok(!freshSignInUrl('abc').includes('provider'))
})

test('the page navigates by itself once per request', () => {
    const items = new Map()
    const storage = () => ({
        getItem: key => items.get(key) ?? null,
        setItem: (key, value) => items.set(key, value),
    })
    assert.equal(claimAutomaticSignIn('a', storage), true)
    assert.equal(claimAutomaticSignIn('a', storage), false)
    assert.equal(claimAutomaticSignIn('b', storage), true)
})

test('without storage the page never navigates by itself', () => {
    const blocked = () => {
        throw new Error('blocked')
    }
    assert.equal(claimAutomaticSignIn('a', blocked), false)
})
