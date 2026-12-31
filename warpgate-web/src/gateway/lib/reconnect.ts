export type Gone = 'login_ended' | 'not_found'

// Asks the server for the session and says why it is gone, or `null` if the
// answer doesn't say that it is.
export async function whyGone(
    getSession: () => Promise<unknown>,
): Promise<Gone | null> {
    try {
        await getSession()
    } catch (e) {
        const status = (e as { response?: Response }).response?.status
        if (status === 401 || status === 410) {
            return 'login_ended'
        }
        if (status === 404) {
            return 'not_found'
        }
    }
    return null
}

export interface ReconnectSteps {
    isGone?: () => Promise<boolean>
    // Read after the answer: the page may have closed the socket meanwhile.
    isClosed: () => boolean
    reconnect: () => void
    stop: () => void
}

export async function askThenReconnect({
    isGone,
    isClosed,
    reconnect,
    stop,
}: ReconnectSteps): Promise<void> {
    let gone = false
    if (isGone) {
        try {
            gone = await isGone()
        } catch {
            // No answer, for example with the network down: try to reconnect.
        }
    }
    if (isClosed()) {
        return
    }
    if (gone) {
        stop()
    } else {
        reconnect()
    }
}
