const MFA_SETUP_REQUIRED_HEADER = 'x-warpgate-mfa-setup-required'

interface PostContext {
    url: string
    response: Response
}

// The approval page's calls (`/api/auth/state/<id>` and its actions) need a
// signed-in session, unlike the rest of `/api/auth/`, which the login page
// calls while signed out.
function is401ExpectedEndpoint(url: string): boolean {
    return /\/api\/(auth|sso)\//.test(url) && !/\/api\/auth\/state\//.test(url)
}

// `#/login/<id>` is the approval page, not the login page.
function onLoginPage(): boolean {
    return /^#\/login\/?(\?|$)/.test(location.hash)
}

function redirectTo(hashRoute: string): void {
    window.location.assign(`/@warpgate#${hashRoute}`)
}

export const apiErrorRedirectMiddleware = {
    async post({ url, response }: PostContext): Promise<void> {
        if (response.ok) {
            return
        }
        if (
            response.status === 403 &&
            response.headers.has(MFA_SETUP_REQUIRED_HEADER)
        ) {
            if (!location.hash.startsWith('#/mfa-setup')) {
                redirectTo('/mfa-setup')
            }
            return
        }
        if (
            response.status === 401 &&
            !is401ExpectedEndpoint(url) &&
            !onLoginPage()
        ) {
            const next = location.pathname + location.hash
            redirectTo(`/login?next=${encodeURIComponent(next)}`)
        }
    },
}
