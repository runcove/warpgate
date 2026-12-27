// Sending the browser to sign in again for an approval request that needs a
// recent sign-in, and back to that request afterwards.

const TRIED_KEY = 'warpgate-fresh-sign-in'

// `provider` is the one the session signed in with; without it the server
// starts the only one configured, or shows the login page.
export function freshSignInUrl(stateId: string, provider?: string): string {
    const params = new URLSearchParams({
        force: '1',
        next: `/@warpgate#/login/${encodeURIComponent(stateId)}`,
    })
    if (provider) {
        params.set('provider', provider)
    }
    return `/@warpgate/api/sso/auto-start?${params}`
}

// Whether the page may send the browser to sign in again by itself: once per
// request and tab, so a sign-in that doesn't help, or Back from the provider,
// ends at the page and not in a loop. The mark is not in the return URL
// because a refused sign-in doesn't come back to that URL. Without storage
// the page never navigates by itself.
export function claimAutomaticSignIn(
    stateId: string,
    storage: () => Pick<Storage, 'getItem' | 'setItem'> = () => sessionStorage,
): boolean {
    try {
        if (storage().getItem(TRIED_KEY) === stateId) {
            return false
        }
        storage().setItem(TRIED_KEY, stateId)
        return true
    } catch {
        return false
    }
}
